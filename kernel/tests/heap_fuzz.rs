//! Random operations against the kernel's allocator for mod memory, with a
//! model of the guest memory beside it. Checks that no two live blocks
//! overlap, that every block and every copy lies in pages the kernel grew,
//! that a pointer the kernel did not hand out never frees a block, and that
//! the counters add up.

use carbon::mods::mem::{Heap, MAX_ALLOC, PAGE, Realloc, Scope};
use std::collections::BTreeMap;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

struct Memory {
    pages: u32,
    max: u32,
    /// Page ranges the kernel grew.
    kernel: Vec<(u32, u32)>,
}

impl Memory {
    fn kernel_owns(&self, start: u64, end: u64) -> bool {
        // The range may span adjacent kernel runs
        let mut at = start;
        while at < end {
            let page = (at / PAGE as u64) as u32;
            if !self.kernel.iter().any(|&(s, n)| page >= s && page < s + n) {
                return false;
            }
            at = (page as u64 + 1) * PAGE as u64;
        }
        true
    }
}

fn size(rng: &mut Rng) -> u32 {
    match rng.below(100) {
        0..=59 => rng.below(300) as u32,
        60..=84 => rng.below(70_000) as u32,
        85..=96 => rng.below(600_000) as u32,
        97 => MAX_ALLOC,
        98 => u32::MAX - rng.below(64) as u32,
        _ => (1u32 << rng.below(32))
            .wrapping_add(rng.below(3) as u32)
            .wrapping_sub(1),
    }
}

fn run(seed: u64, initial: u32, max: u32, steps: usize) {
    let mut rng = Rng(seed | 1);
    let mut memory = Memory {
        pages: initial,
        max,
        kernel: Vec::new(),
    };
    let mut heap = Heap::new();
    // start -> (end, is_arena)
    let mut live: BTreeMap<u32, (u64, bool)> = BTreeMap::new();
    let mut grown_by_kernel = 0u32;
    let mut seq = 1u64;

    macro_rules! grow {
        () => {
            &mut |pages: u32| {
                if memory.pages as u64 + pages as u64 > memory.max as u64 {
                    return None;
                }
                let start = memory.pages;
                memory.pages += pages;
                memory.kernel.push((start, pages));
                grown_by_kernel += pages;
                Some(start)
            }
        };
    }

    let check_new =
        |memory: &Memory, live: &BTreeMap<u32, (u64, bool)>, ptr: u32, size: u32, what: &str| {
            let size = size.max(1) as u64;
            let (start, end) = (ptr as u64, ptr as u64 + size);
            assert!(ptr != 0, "{what}: null handed out");
            assert_eq!(ptr % 16, 0, "{what}: misaligned {ptr}");
            assert!(
                end <= memory.pages as u64 * PAGE as u64,
                "{what}: {ptr}+{size} beyond memory of {} pages (seed {seed})",
                memory.pages
            );
            assert!(
                memory.kernel_owns(start, end),
                "{what}: {ptr}+{size} is in pages the guest owns (seed {seed})"
            );
            if let Some((&s, &(e, _))) = live.range(..=ptr).next_back() {
                assert!(
                    e <= start,
                    "{what}: {ptr}+{size} overlaps {s}..{e} (seed {seed})"
                );
            }
            if let Some((&s, _)) = live.range(ptr..).next() {
                assert!(
                    s as u64 >= end,
                    "{what}: {ptr}+{size} overlaps block at {s} (seed {seed})"
                );
            }
        };

    for _ in 0..steps {
        match rng.below(100) {
            // alloc
            0..=39 => {
                let size = size(&mut rng);
                let scope = if rng.below(2) == 0 {
                    Scope::Request
                } else {
                    Scope::Mod
                };
                if let Some(ptr) = heap.alloc(size, scope, seq, grow!()) {
                    check_new(&memory, &live, ptr, size, "alloc");
                    live.insert(
                        ptr,
                        (ptr as u64 + size.max(1) as u64, scope == Scope::Request),
                    );
                }
            }
            // free a live block, or garbage
            40..=59 => {
                let ptr = if rng.below(8) == 0 || live.is_empty() {
                    rng.next() as u32
                } else {
                    let nth = rng.below(live.len() as u64) as usize;
                    *live.keys().nth(nth).unwrap() + if rng.below(16) == 0 { 16 } else { 0 }
                };
                let known = live.get(&ptr).copied();
                let blocks_before: u32 = heap.stats().live.iter().sum();
                let freed = heap.free(ptr);
                match known {
                    Some((_, false)) => {
                        assert!(freed);
                        live.remove(&ptr);
                    }
                    // Arena blocks stay until the request ends
                    Some((_, true)) => assert!(freed),
                    // The arena keeps no sizes, so a pointer into it is taken
                    // as freed. No block may go away for it, though.
                    None => {
                        let blocks: u32 = heap.stats().live.iter().sum();
                        assert_eq!(blocks, blocks_before, "freed for {ptr} (seed {seed})");
                    }
                }
            }
            // realloc
            60..=84 => {
                let ptr = if rng.below(10) == 0 || live.is_empty() {
                    if rng.below(2) == 0 {
                        0
                    } else {
                        rng.next() as u32
                    }
                } else {
                    let nth = rng.below(live.len() as u64) as usize;
                    *live.keys().nth(nth).unwrap()
                };
                let size = size(&mut rng);
                let known = live.get(&ptr).copied();
                match heap.realloc(ptr, size, seq, grow!()) {
                    Some(Realloc::Same(same)) => {
                        assert_eq!(same, ptr);
                        let (_, arena) = known.expect("resized an unknown pointer");
                        live.remove(&ptr);
                        check_new(&memory, &live, ptr, size, "realloc same");
                        live.insert(ptr, (ptr as u64 + size.max(1) as u64, arena));
                    }
                    Some(Realloc::Moved { from, to, copy }) => {
                        assert_eq!(from, ptr);
                        // A null pointer gives a new mod-scope block; any
                        // other unknown pointer can only be moved out of the arena
                        let arena = ptr != 0 && known.is_none_or(|(_, arena)| arena);
                        if ptr != 0 {
                            // The copy may be longer than what was asked for
                            // (a block has the size of its class, the arena
                            // keeps no sizes) but stays in the kernel's pages
                            let end = ptr as u64 + copy as u64;
                            assert!(
                                memory.kernel_owns(ptr as u64, end),
                                "copies {copy} bytes from {ptr}, out of the kernel's pages"
                            );
                            if let Some((known_end, false)) = known {
                                let room = (known_end - ptr as u64).next_power_of_two().max(16);
                                let pages = (known_end - ptr as u64).div_ceil(PAGE as u64);
                                assert!(
                                    copy as u64 <= room.max(pages * PAGE as u64),
                                    "copies past the old block"
                                );
                            }
                        } else {
                            assert_eq!(copy, 0);
                        }
                        assert!(copy as u64 <= size.max(1) as u64);
                        check_new(&memory, &live, to, size, "realloc moved");
                        live.insert(to, (to as u64 + size.max(1) as u64, arena));
                        if from != 0 {
                            assert!(heap.free(from));
                            if known.is_some_and(|(_, arena)| !arena) {
                                live.remove(&from);
                            }
                        }
                    }
                    None => {}
                }
            }
            // the guest grows its own memory in between
            85..=89 => {
                let pages = rng.below(3) as u32 + 1;
                if memory.pages + pages <= memory.max {
                    memory.pages += pages;
                }
            }
            // the request ends
            90..=93 => {
                heap.end_request();
                live.retain(|_, &mut (_, arena)| !arena);
                seq += 1;
            }
            _ => {
                let stats = heap.stats();
                assert_eq!(stats.kernel_pages, grown_by_kernel);
                let blocks = live.values().filter(|(_, arena)| !arena).count() as u32;
                assert_eq!(stats.live.iter().sum::<u32>(), blocks);
            }
        }
    }
    heap.end_request();
    let rest: Vec<u32> = live
        .iter()
        .filter(|(_, (_, arena))| !arena)
        .map(|(&ptr, _)| ptr)
        .collect();
    for ptr in rest {
        assert!(heap.free(ptr));
    }
    let stats = heap.stats();
    assert_eq!(stats.live_bytes, 0);
    assert_eq!(stats.live.iter().sum::<u32>(), 0);
    assert_eq!(stats.kernel_pages, grown_by_kernel);
}

#[test]
fn fuzz_small_memories() {
    for seed in 1..=400u64 {
        run(
            seed.wrapping_mul(0x9E3779B97F4A7C15),
            (seed % 20) as u32,
            40 + (seed % 300) as u32,
            4000,
        );
    }
}

#[test]
fn fuzz_up_to_4_gib() {
    // The whole 32-bit address space: page 65535 and offsets near 2^32
    for seed in 1..=40u64 {
        run(
            seed.wrapping_mul(0xD1B54A32D192ED03),
            (seed % 3) as u32,
            65536,
            6000,
        );
    }
}

#[test]
fn fuzz_starting_high() {
    // The guest already has nearly everything; the kernel gets the last pages
    for seed in 1..=60u64 {
        run(
            seed.wrapping_mul(0xA24BAED4963EE407),
            65536 - 1 - (seed % 40) as u32,
            65536,
            3000,
        );
    }
}
