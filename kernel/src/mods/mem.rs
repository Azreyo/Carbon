//! The kernel's allocator for a mod's linear memory.
//!
//! A mod asks the kernel for memory; the kernel hands out pieces of the mod's
//! own linear memory and keeps every piece of bookkeeping on its side, where
//! the mod cannot reach it. There are two scopes:
//!
//! * `Request`: a bump arena the kernel empties when the request ends, so a
//!   mod cannot leak memory it asked for per request.
//! * `Mod`: long-lived blocks in size classes, counted per class, which is
//!   what the leak watcher reads. A page of blocks costs the kernel one bit
//!   per block, so a mod cannot make the kernel spend memory outside its quota.
//!
//! Linear memory only grows, so pages are never returned to the OS here: they
//! go back to a pool and are reused. Everything is freed at once when the
//! instance is destroyed.
//!
//! The allocator only touches pages the kernel grew itself. Whatever a mod
//! grows on its own is left alone (and counted by the host as untracked).

use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Size of a WebAssembly page.
pub const PAGE: u32 = 65536;
const ALIGN: u32 = 16;
/// Largest single allocation.
pub const MAX_ALLOC: u32 = 1 << 30;
/// Pages asked from the OS at a time, to keep the number of grow calls low.
const GROW_STEP: u32 = 4;

/// Block sizes of the `Mod` scope. Anything larger gets whole pages.
pub const CLASSES: [u32; 20] = [
    16, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536, 2048, 3072, 4096, 8192, 16384,
    32768, 65536,
];
/// Index used for allocations larger than the largest class.
pub const LARGE: usize = CLASSES.len();
/// Number of counters in `HeapStats::live`: one per class plus the large ones.
pub const SLOTS: usize = CLASSES.len() + 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// Freed by the kernel when the current request ends.
    Request,
    /// Lives until the mod frees it or the instance is destroyed.
    Mod,
}

impl Scope {
    pub fn from_abi(value: i32) -> Option<Scope> {
        match value {
            0 => Some(Scope::Request),
            1 => Some(Scope::Mod),
            _ => None,
        }
    }
}

/// What a realloc did. The caller copies the bytes for `Moved`, then frees `from`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Realloc {
    Same(u32),
    Moved { from: u32, to: u32, copy: u32 },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HeapStats {
    /// Bytes held by live `Mod` blocks (their real footprint).
    pub live_bytes: u64,
    /// Live `Mod` blocks per size class; the last slot counts large blocks.
    pub live: [u32; SLOTS],
    /// Pages the kernel grew for this heap.
    pub kernel_pages: u32,
    /// Bytes handed out from the request arena since the last reset.
    pub arena_bytes: u64,
}

/// A page cut into blocks of one size class. One bit per block is all the
/// kernel keeps, so its bookkeeping stays a small fraction of the memory it
/// describes, whatever the mod allocates.
struct ClassPage {
    class: u8,
    used: u32,
    /// Bit set = block in use. Bits past the last block are set for good.
    bitmap: Vec<u64>,
    /// The request during which the page was taken.
    since: u64,
}

impl ClassPage {
    fn new(class: usize, since: u64) -> Self {
        let blocks = blocks_per_page(class);
        let mut bitmap = vec![0u64; blocks.div_ceil(64) as usize];
        for index in blocks..(bitmap.len() as u32 * 64) {
            bitmap[(index / 64) as usize] |= 1 << (index % 64);
        }
        ClassPage {
            class: class as u8,
            used: 0,
            bitmap,
            since,
        }
    }

    /// Marks the lowest free block as used and returns its index.
    fn take(&mut self) -> Option<u32> {
        let (word_index, word) = self
            .bitmap
            .iter_mut()
            .enumerate()
            .find(|(_, word)| **word != u64::MAX)?;
        let bit = word.trailing_ones();
        *word |= 1 << bit;
        self.used += 1;
        Some(word_index as u32 * 64 + bit)
    }

    /// Marks a block as free. False if it was not in use.
    fn release(&mut self, index: u32) -> bool {
        let Some(word) = self.bitmap.get_mut((index / 64) as usize) else {
            return false;
        };
        let mask = 1u64 << (index % 64);
        if *word & mask == 0 {
            return false;
        }
        *word &= !mask;
        self.used -= 1;
        true
    }
}

/// An allocation larger than the largest class: whole pages.
struct Large {
    pages: u32,
    born: u64,
}

/// Free page runs, sorted by start and merged with their neighbours.
#[derive(Default)]
struct Spans {
    free: Vec<(u32, u32)>,
}

impl Spans {
    fn take(&mut self, pages: u32) -> Option<u32> {
        let index = self.free.iter().position(|&(_, len)| len >= pages)?;
        let (start, len) = self.free[index];
        if len == pages {
            self.free.remove(index);
        } else {
            self.free[index] = (start + pages, len - pages);
        }
        Some(start)
    }

    fn give(&mut self, start: u32, pages: u32) {
        if pages == 0 {
            return;
        }
        let index = self.free.partition_point(|&(s, _)| s < start);
        self.free.insert(index, (start, pages));
        if index + 1 < self.free.len() && start + pages == self.free[index + 1].0 {
            self.free[index].1 += self.free[index + 1].1;
            self.free.remove(index + 1);
        }
        if index > 0 && self.free[index - 1].0 + self.free[index - 1].1 == start {
            self.free[index - 1].1 += self.free[index].1;
            self.free.remove(index);
        }
    }
}

fn class_of(size: u32) -> Option<usize> {
    CLASSES.iter().position(|&class| class >= size)
}

fn blocks_per_page(class: usize) -> u32 {
    PAGE / CLASSES[class]
}

fn pages_for(size: u32) -> u32 {
    size.div_ceil(PAGE)
}

fn offset(page: u32) -> u64 {
    page as u64 * PAGE as u64
}

fn round_up(size: u32) -> u64 {
    (size as u64).next_multiple_of(ALIGN as u64)
}

#[derive(Default)]
pub struct Heap {
    spans: Spans,
    kernel_pages: u32,

    /// Page runs of the request arena: first page -> page count.
    arena_spans: BTreeMap<u32, u32>,
    arena_cur: u64,
    arena_end: u64,
    /// The newest arena allocation, which can be resized where it is.
    arena_last: Option<(u32, u32)>,
    arena_bytes: u64,

    class_pages: HashMap<u32, ClassPage>,
    /// (class, page) of every class page that has a free block.
    partial: BTreeSet<(u8, u32)>,
    large: HashMap<u32, Large>,
    live: [u32; SLOTS],
    live_bytes: u64,

    /// Frees and reallocs of pointers the kernel never handed out.
    pub bad_pointers: u64,
    /// Allocations that failed because the memory could not grow.
    pub out_of_memory: u64,
}

impl Heap {
    pub fn new() -> Self {
        Heap::default()
    }

    /// Takes `pages` from the pool, growing the memory if the pool is empty.
    /// `grow` adds pages to the linear memory and returns the first new page.
    fn take_pages(&mut self, pages: u32, grow: &mut dyn FnMut(u32) -> Option<u32>) -> Option<u32> {
        if let Some(start) = self.spans.take(pages) {
            return Some(start);
        }
        // Try a bigger step first. Near the quota only the exact size may
        // fit, or just what is missing after the free pages at the end.
        let step = pages.max(GROW_STEP);
        let tail = self.spans.free.last().map_or(0, |&(_, len)| len);
        let sizes = [step, pages, pages.saturating_sub(tail)];
        let mut attempt = None;
        for (index, &size) in sizes.iter().enumerate() {
            if size > 0 && !sizes[..index].contains(&size) {
                attempt = grow(size).map(|start| (start, size));
                if attempt.is_some() {
                    break;
                }
            }
        }
        let Some((mut start, mut grown)) = attempt else {
            self.out_of_memory += 1;
            return None;
        };
        self.kernel_pages += grown;
        if start == 0 {
            // Offset 0 is the null pointer and is never handed out
            start = 1;
            grown -= 1;
        }
        self.spans.give(start, grown);
        let taken = self.spans.take(pages);
        if taken.is_none() {
            self.out_of_memory += 1;
        }
        taken
    }

    /// Allocates `size` bytes. `seq` is the number of the current request.
    /// Returns the offset in the mod's memory, or None when memory is out.
    pub fn alloc(
        &mut self,
        size: u32,
        scope: Scope,
        seq: u64,
        grow: &mut dyn FnMut(u32) -> Option<u32>,
    ) -> Option<u32> {
        if size > MAX_ALLOC {
            return None;
        }
        let size = size.max(1);
        match scope {
            Scope::Request => self.alloc_arena(size, grow),
            Scope::Mod => self.alloc_block(size, seq, grow),
        }
    }

    fn alloc_arena(&mut self, size: u32, grow: &mut dyn FnMut(u32) -> Option<u32>) -> Option<u32> {
        let rounded = round_up(size);
        if self.arena_cur + rounded > self.arena_end {
            let pages = pages_for(size);
            let start = self.take_pages(pages, grow)?;
            self.arena_spans.insert(start, pages);
            self.arena_cur = offset(start);
            self.arena_end = offset(start) + offset(pages);
        }
        let ptr = u32::try_from(self.arena_cur).ok()?;
        self.arena_cur += rounded;
        self.arena_last = Some((ptr, size));
        self.arena_bytes += rounded;
        Some(ptr)
    }

    fn alloc_block(
        &mut self,
        size: u32,
        seq: u64,
        grow: &mut dyn FnMut(u32) -> Option<u32>,
    ) -> Option<u32> {
        let Some(class) = class_of(size) else {
            let pages = pages_for(size);
            let start = self.take_pages(pages, grow)?;
            self.large.insert(start, Large { pages, born: seq });
            self.live[LARGE] += 1;
            self.live_bytes += offset(pages);
            return u32::try_from(offset(start)).ok();
        };

        // The lowest page of the class with room, or a fresh one
        let key = class as u8;
        let partial = self.partial.range((key, 0)..=(key, u32::MAX)).next();
        let page = match partial {
            Some(&(_, page)) => page,
            None => {
                let page = self.take_pages(1, grow)?;
                self.class_pages.insert(page, ClassPage::new(class, seq));
                self.partial.insert((key, page));
                page
            }
        };
        let class_page = self.class_pages.get_mut(&page)?;
        let index = class_page.take()?;
        if class_page.used == blocks_per_page(class) {
            self.partial.remove(&(key, page));
        }
        self.live[class] += 1;
        self.live_bytes += CLASSES[class] as u64;
        u32::try_from(offset(page) + index as u64 * CLASSES[class] as u64).ok()
    }

    /// The end of the arena page run that holds `ptr`, if one does.
    fn arena_run_end(&self, ptr: u32) -> Option<u64> {
        let (&start, &pages) = self.arena_spans.range(..=ptr / PAGE).next_back()?;
        let end = offset(start) + offset(pages);
        ((ptr as u64) < end).then_some(end)
    }

    /// Frees a `Mod` block and gives a page nobody uses back to the pool.
    fn free_block(&mut self, ptr: u32) -> bool {
        let page = ptr / PAGE;
        if let Some(class_page) = self.class_pages.get_mut(&page) {
            let class = class_page.class as usize;
            let within = ptr % PAGE;
            if !within.is_multiple_of(CLASSES[class])
                || !class_page.release(within / CLASSES[class])
            {
                return false;
            }
            self.live[class] -= 1;
            self.live_bytes -= CLASSES[class] as u64;
            if class_page.used == 0 {
                self.class_pages.remove(&page);
                self.partial.remove(&(class as u8, page));
                self.spans.give(page, 1);
            } else {
                self.partial.insert((class as u8, page));
            }
            return true;
        }
        if ptr.is_multiple_of(PAGE)
            && let Some(large) = self.large.remove(&page)
        {
            self.live[LARGE] -= 1;
            self.live_bytes -= offset(large.pages);
            self.spans.give(page, large.pages);
            return true;
        }
        false
    }

    /// Frees a block. Returns false for a pointer the kernel did not hand out.
    pub fn free(&mut self, ptr: u32) -> bool {
        // Arena memory goes back all at once when the request ends
        if self.free_block(ptr) || self.arena_run_end(ptr).is_some() {
            return true;
        }
        self.bad_pointers += 1;
        false
    }

    /// Room in the `Mod` block at `ptr`, with the slot it counts in.
    fn block_capacity(&self, ptr: u32) -> Option<(usize, u64)> {
        let page = ptr / PAGE;
        if let Some(class_page) = self.class_pages.get(&page) {
            let class = class_page.class as usize;
            let index = (ptr % PAGE) / CLASSES[class];
            let used = class_page
                .bitmap
                .get((index / 64) as usize)
                .is_some_and(|word| word & (1 << (index % 64)) != 0);
            return (used && (ptr % PAGE).is_multiple_of(CLASSES[class]))
                .then_some((class, CLASSES[class] as u64));
        }
        let large = self.large.get(&page).filter(|_| ptr.is_multiple_of(PAGE))?;
        Some((LARGE, offset(large.pages)))
    }

    /// Resizes an allocation, keeping it in its scope. A null `ptr` allocates
    /// a `Mod` block. Returns None when memory is out or `ptr` is unknown.
    /// For `Moved` the caller copies `copy` bytes and frees `from`; the copy
    /// may be longer than the old allocation, never longer than the new one.
    pub fn realloc(
        &mut self,
        ptr: u32,
        size: u32,
        seq: u64,
        grow: &mut dyn FnMut(u32) -> Option<u32>,
    ) -> Option<Realloc> {
        if size > MAX_ALLOC {
            return None;
        }
        let size = size.max(1);
        if ptr == 0 {
            let to = self.alloc_block(size, seq, grow)?;
            return Some(Realloc::Moved {
                from: 0,
                to,
                copy: 0,
            });
        }

        if let Some((slot, capacity)) = self.block_capacity(ptr) {
            // Stays where it is while it belongs to the same class or page count
            let same = match class_of(size) {
                Some(class) => class == slot,
                None => slot == LARGE && offset(pages_for(size)) == capacity,
            };
            if same {
                return Some(Realloc::Same(ptr));
            }
            let to = self.alloc_block(size, seq, grow)?;
            let copy = capacity.min(size as u64) as u32;
            return Some(Realloc::Moved {
                from: ptr,
                to,
                copy,
            });
        }

        if let Some(run_end) = self.arena_run_end(ptr) {
            let mut known = None;
            if let Some((last, old)) = self.arena_last
                && last == ptr
            {
                // The newest allocation can grow or shrink where it is
                let new_end = ptr as u64 + round_up(size);
                if new_end <= self.arena_end {
                    self.arena_bytes = self.arena_bytes + round_up(size) - round_up(old);
                    self.arena_cur = new_end;
                    self.arena_last = Some((ptr, size));
                    return Some(Realloc::Same(ptr));
                }
                known = Some(old as u64);
            }
            // The arena keeps no sizes: what follows the old allocation in its
            // page run is copied along, which is the mod's own memory anyway
            let old = known.unwrap_or(run_end - ptr as u64);
            let to = self.alloc_arena(size, grow)?;
            let copy = old.min(size as u64) as u32;
            return Some(Realloc::Moved {
                from: ptr,
                to,
                copy,
            });
        }

        self.bad_pointers += 1;
        None
    }

    /// Ends a request: everything allocated in the `Request` scope is gone.
    pub fn end_request(&mut self) {
        for (start, pages) in std::mem::take(&mut self.arena_spans) {
            self.spans.give(start, pages);
        }
        self.arena_last = None;
        self.arena_cur = 0;
        self.arena_end = 0;
        self.arena_bytes = 0;
    }

    pub fn stats(&self) -> HeapStats {
        HeapStats {
            live_bytes: self.live_bytes,
            live: self.live,
            kernel_pages: self.kernel_pages,
            arena_bytes: self.arena_bytes,
        }
    }

    /// The request during which the oldest memory of a slot was taken: its
    /// first page for a size class, its oldest block for large ones.
    pub fn oldest(&self, slot: usize) -> Option<u64> {
        if slot == LARGE {
            return self.large.values().map(|large| large.born).min();
        }
        self.class_pages
            .values()
            .filter(|page| page.class as usize == slot)
            .map(|page| page.since)
            .min()
    }

    /// Entries the kernel keeps on its own side for this heap.
    #[cfg(test)]
    fn records(&self) -> usize {
        self.class_pages.len()
            + self
                .class_pages
                .values()
                .map(|page| page.bitmap.len())
                .sum::<usize>()
            + self.partial.len()
            + self.large.len()
            + self.arena_spans.len()
            + self.spans.free.len()
    }
}

/// Block size of a stats slot, for messages. Large blocks have none.
pub fn slot_size(slot: usize) -> Option<u32> {
    CLASSES.get(slot).copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A linear memory that starts with `initial` pages and may hold `max`.
    struct Memory {
        pages: u32,
        max: u32,
        grows: u32,
    }

    impl Memory {
        fn new(initial: u32, max: u32) -> Self {
            Memory {
                pages: initial,
                max,
                grows: 0,
            }
        }

        fn grow(&mut self) -> impl FnMut(u32) -> Option<u32> + '_ {
            |pages| {
                if self.pages + pages > self.max {
                    return None;
                }
                let start = self.pages;
                self.pages += pages;
                self.grows += 1;
                Some(start)
            }
        }
    }

    #[test]
    fn blocks_are_aligned_distinct_and_outside_the_mods_own_pages() {
        let mut memory = Memory::new(2, 100);
        let mut heap = Heap::new();
        let mut seen = std::collections::HashSet::new();
        for size in [1, 16, 17, 100, 1000, 5000, 70_000, 200_000] {
            for _ in 0..3 {
                let ptr = heap.alloc(size, Scope::Mod, 1, &mut memory.grow()).unwrap();
                assert_eq!(ptr % ALIGN, 0);
                assert!(ptr >= 2 * PAGE, "inside the mod's initial pages: {ptr}");
                assert!(ptr as u64 + size as u64 <= offset(memory.pages));
                assert!(seen.insert(ptr));
            }
        }
    }

    #[test]
    fn power_of_two_blocks_are_aligned_to_their_size() {
        // The SDK's allocator relies on this for alignments above 16
        let mut memory = Memory::new(1, 400);
        let mut heap = Heap::new();
        for shift in 4..=16 {
            let size = 1u32 << shift;
            for _ in 0..3 {
                let ptr = heap.alloc(size, Scope::Mod, 1, &mut memory.grow()).unwrap();
                assert_eq!(ptr % size, 0, "size {size}");
            }
        }
        let large = heap
            .alloc(5 * PAGE, Scope::Mod, 1, &mut memory.grow())
            .unwrap();
        assert_eq!(large % PAGE, 0);
    }

    #[test]
    fn freed_blocks_are_reused_and_counted() {
        let mut memory = Memory::new(1, 100);
        let mut heap = Heap::new();
        let a = heap.alloc(40, Scope::Mod, 1, &mut memory.grow()).unwrap();
        assert_eq!(heap.stats().live_bytes, 48);
        assert_eq!(heap.stats().live[2], 1);
        assert!(heap.free(a));
        assert_eq!(heap.stats().live_bytes, 0);
        assert_eq!(heap.stats().live[2], 0);
        let b = heap.alloc(48, Scope::Mod, 2, &mut memory.grow()).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn bad_pointers_are_refused_not_trusted() {
        let mut memory = Memory::new(1, 100);
        let mut heap = Heap::new();
        let a = heap.alloc(64, Scope::Mod, 1, &mut memory.grow()).unwrap();
        assert!(!heap.free(a + 8));
        assert!(!heap.free(12345));
        assert!(heap.free(a));
        assert!(!heap.free(a), "double free");
        assert_eq!(heap.realloc(a, 10, 1, &mut memory.grow()), None);
        assert_eq!(heap.bad_pointers, 4);
    }

    #[test]
    fn request_memory_is_gone_when_the_request_ends() {
        let mut memory = Memory::new(1, 100);
        let mut heap = Heap::new();
        for round in 0..50 {
            for size in [10, 3000, 100_000] {
                let ptr = heap
                    .alloc(size, Scope::Request, round, &mut memory.grow())
                    .unwrap();
                assert_eq!(ptr % ALIGN, 0);
            }
            assert!(heap.stats().arena_bytes >= 103_010);
            heap.end_request();
            assert_eq!(heap.stats().arena_bytes, 0);
        }
        // The same pages served every round
        assert!(
            memory.pages <= 1 + 8,
            "arena pages were not reused: {}",
            memory.pages
        );
        assert_eq!(heap.stats().live_bytes, 0);
    }

    #[test]
    fn large_blocks_return_their_pages() {
        let mut memory = Memory::new(1, 100);
        let mut heap = Heap::new();
        let a = heap
            .alloc(3 * PAGE, Scope::Mod, 1, &mut memory.grow())
            .unwrap();
        assert_eq!(heap.stats().live[LARGE], 1);
        assert_eq!(heap.stats().live_bytes, 3 * PAGE as u64);
        let pages = memory.pages;
        assert!(heap.free(a));
        let b = heap
            .alloc(3 * PAGE, Scope::Mod, 2, &mut memory.grow())
            .unwrap();
        assert_eq!(a, b);
        assert_eq!(memory.pages, pages);
    }

    #[test]
    fn the_quota_makes_alloc_fail_cleanly() {
        let mut memory = Memory::new(1, 3);
        let mut heap = Heap::new();
        // Two pages are available: the step of four is refused, the exact size fits
        assert!(
            heap.alloc(PAGE, Scope::Mod, 1, &mut memory.grow())
                .is_some()
        );
        assert!(
            heap.alloc(PAGE, Scope::Mod, 1, &mut memory.grow())
                .is_some()
        );
        assert_eq!(heap.alloc(PAGE, Scope::Mod, 1, &mut memory.grow()), None);
        assert_eq!(heap.alloc(16, Scope::Request, 1, &mut memory.grow()), None);
        assert_eq!(
            heap.alloc(MAX_ALLOC + 1, Scope::Mod, 1, &mut memory.grow()),
            None
        );
        assert_eq!(heap.stats().kernel_pages, 2);
        // Only the two allocations that got nothing count, not the refused steps
        assert_eq!(heap.out_of_memory, 2);
    }

    #[test]
    fn realloc_keeps_or_moves() {
        let mut memory = Memory::new(1, 100);
        let mut heap = Heap::new();
        let a = heap.alloc(20, Scope::Mod, 1, &mut memory.grow()).unwrap();
        assert_eq!(
            heap.realloc(a, 32, 1, &mut memory.grow()),
            Some(Realloc::Same(a))
        );
        let moved = heap.realloc(a, 33, 1, &mut memory.grow()).unwrap();
        let Realloc::Moved { from, to, copy } = moved else {
            panic!("{moved:?}")
        };
        assert_eq!((from, copy), (a, 32));
        assert_ne!(to, a);
        assert!(heap.free(from));

        let fresh = heap.realloc(0, 10, 1, &mut memory.grow()).unwrap();
        assert!(matches!(
            fresh,
            Realloc::Moved {
                from: 0,
                copy: 0,
                ..
            }
        ));

        // Arena: the last allocation grows in place, an older one moves
        let x = heap
            .alloc(10, Scope::Request, 1, &mut memory.grow())
            .unwrap();
        let y = heap
            .alloc(10, Scope::Request, 1, &mut memory.grow())
            .unwrap();
        assert_eq!(
            heap.realloc(y, 500, 1, &mut memory.grow()),
            Some(Realloc::Same(y))
        );
        let moved = heap.realloc(x, 500, 1, &mut memory.grow()).unwrap();
        // The arena keeps no sizes, so the copy may be longer, never shorter
        assert!(
            matches!(moved, Realloc::Moved { from, copy, .. } if from == x && (10..=500).contains(&copy))
        );
        assert!(heap.free(x));

        // A block that shrinks into another class moves there
        let big = heap
            .alloc(60_000, Scope::Mod, 1, &mut memory.grow())
            .unwrap();
        let moved = heap.realloc(big, 100, 1, &mut memory.grow()).unwrap();
        assert!(matches!(moved, Realloc::Moved { from, copy: 100, .. } if from == big));
        let large = heap
            .alloc(3 * PAGE, Scope::Mod, 1, &mut memory.grow())
            .unwrap();
        assert_eq!(
            heap.realloc(large, 3 * PAGE - 5, 1, &mut memory.grow()),
            Some(Realloc::Same(large))
        );
    }

    #[test]
    fn offset_zero_is_never_handed_out() {
        let mut memory = Memory::new(0, 100);
        let mut heap = Heap::new();
        for _ in 0..10 {
            assert_ne!(heap.alloc(PAGE, Scope::Mod, 1, &mut memory.grow()), Some(0));
        }
        assert_ne!(
            heap.alloc(8, Scope::Request, 1, &mut memory.grow()),
            Some(0)
        );
    }

    #[test]
    fn oldest_memory_of_a_slot_is_found() {
        let mut memory = Memory::new(1, 100);
        let mut heap = Heap::new();
        let first = heap.alloc(40, Scope::Mod, 7, &mut memory.grow()).unwrap();
        let second = heap.alloc(40, Scope::Mod, 9, &mut memory.grow()).unwrap();
        assert_eq!(heap.oldest(2), Some(7));
        assert_eq!(heap.oldest(3), None);
        heap.free(first);
        heap.free(second);
        assert_eq!(heap.oldest(2), None);
        heap.alloc(40, Scope::Mod, 12, &mut memory.grow()).unwrap();
        assert_eq!(heap.oldest(2), Some(12));
        heap.alloc(PAGE + 1, Scope::Mod, 15, &mut memory.grow())
            .unwrap();
        assert_eq!(heap.oldest(LARGE), Some(15));
    }

    #[test]
    fn a_page_nobody_uses_serves_other_sizes() {
        // Two pages in all: filling one with small blocks and freeing them
        // must leave both for a large block
        let mut memory = Memory::new(1, 3);
        let mut heap = Heap::new();
        let small: Vec<u32> = (0..4096)
            .map(|_| heap.alloc(16, Scope::Mod, 1, &mut memory.grow()).unwrap())
            .collect();
        assert_eq!(heap.stats().live[0], 4096);
        assert_eq!(
            heap.alloc(2 * PAGE, Scope::Mod, 1, &mut memory.grow()),
            None
        );
        for ptr in small {
            assert!(heap.free(ptr));
        }
        assert_eq!(heap.stats().live_bytes, 0);
        assert!(
            heap.alloc(2 * PAGE, Scope::Mod, 1, &mut memory.grow())
                .is_some()
        );
    }

    #[test]
    fn every_block_of_every_class_is_handed_out_once() {
        let mut memory = Memory::new(1, 2000);
        let mut heap = Heap::new();
        for (class, &size) in CLASSES.iter().enumerate() {
            let count = PAGE / size + 3;
            let mut seen = std::collections::HashSet::new();
            for _ in 0..count {
                let ptr = heap.alloc(size, Scope::Mod, 1, &mut memory.grow()).unwrap();
                assert!(ptr as u64 + size as u64 <= offset(memory.pages));
                assert!(seen.insert(ptr / size), "overlap in class {size}");
            }
            assert_eq!(heap.stats().live[class], count);
        }
    }

    #[test]
    fn the_kernel_side_stays_small_whatever_the_mod_allocates() {
        // A mod filling 16 MiB with the smallest blocks and with arena bytes
        let mut memory = Memory::new(1, 257);
        let mut heap = Heap::new();
        let mut blocks = 0u32;
        while heap.alloc(1, Scope::Mod, 1, &mut memory.grow()).is_some() {
            blocks += 1;
        }
        assert!(blocks >= 1_000_000, "{blocks}");
        // One record per page plus one word per 64 blocks: well under 1 % of 16 MiB
        assert!(heap.records() * 8 < 160_000, "{}", heap.records());

        let mut heap = Heap::new();
        let mut memory = Memory::new(1, 257);
        while heap
            .alloc(1, Scope::Request, 1, &mut memory.grow())
            .is_some()
        {}
        assert!(heap.records() <= 600, "{}", heap.records());
        heap.end_request();
        assert!(heap.records() <= 2, "{}", heap.records());
    }

    #[test]
    fn pointers_inside_blocks_and_double_frees_are_refused() {
        let mut memory = Memory::new(1, 100);
        let mut heap = Heap::new();
        let a = heap.alloc(100, Scope::Mod, 1, &mut memory.grow()).unwrap();
        let b = heap.alloc(100, Scope::Mod, 1, &mut memory.grow()).unwrap();
        assert!(!heap.free(a + 16));
        assert_eq!(heap.realloc(a + 16, 10, 1, &mut memory.grow()), None);
        assert!(heap.free(a));
        assert!(!heap.free(a));
        assert_eq!(heap.realloc(a, 10, 1, &mut memory.grow()), None);
        // A free slot next to a used one is not a block either
        assert!(!heap.free(b + 128));
        assert_eq!(heap.stats().live[5], 1);
        let large = heap
            .alloc(2 * PAGE, Scope::Mod, 1, &mut memory.grow())
            .unwrap();
        assert!(!heap.free(large + PAGE));
        assert!(heap.free(large));
        assert!(!heap.free(large));
        assert_eq!(heap.bad_pointers, 7);
    }

    #[test]
    fn spans_merge_with_their_neighbours() {
        let mut spans = Spans::default();
        spans.give(10, 2);
        spans.give(14, 2);
        spans.give(12, 2);
        assert_eq!(spans.free, vec![(10, 6)]);
        assert_eq!(spans.take(4), Some(10));
        assert_eq!(spans.free, vec![(14, 2)]);
        assert_eq!(spans.take(3), None);
    }
}
