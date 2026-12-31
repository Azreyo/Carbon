//! Logging: levels, categories, one line per event, rotation by size
//! (port of src/logging.c).

use std::fmt::{self, Write as _};
use std::fs::{self, File, OpenOptions};
use std::io::{self, IsTerminal, Write as _};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::config::LogMode;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Error = 1,
    Warn = 2,
    Info = 3,
    Debug = 4,
    Trace = 5,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Category {
    General,
    Security,
    Network,
    Http,
    Ssl,
    WebSocket,
    Cache,
    Performance,
    Mod,
}

impl Level {
    fn label(self) -> &'static str {
        match self {
            Level::Error => "ERROR",
            Level::Warn => "WARN ",
            Level::Info => "INFO ",
            Level::Debug => "DEBUG",
            Level::Trace => "TRACE",
        }
    }

    fn color(self) -> &'static str {
        match self {
            Level::Error => "\x1b[31m",
            Level::Warn => "\x1b[33m",
            Level::Info => "\x1b[32m",
            Level::Debug => "\x1b[36m",
            Level::Trace => "\x1b[35m",
        }
    }
}

impl Category {
    fn label(self) -> &'static str {
        match self {
            Category::General => "GENERAL",
            Category::Security => "SECURITY",
            Category::Network => "NETWORK",
            Category::Http => "HTTP",
            Category::Ssl => "SSL",
            Category::WebSocket => "WEBSOCKET",
            Category::Cache => "CACHE",
            Category::Performance => "PERF",
            Category::Mod => "MOD",
        }
    }
}

const COLOR_RESET: &str = "\x1b[0m";
/// The C logger's message buffer is 4096 bytes including the terminator.
const MAX_MESSAGE: usize = 4095;
/// The log file is rotated when it has this many bytes.
pub const MAX_FILE_SIZE: u64 = 100 * 1024 * 1024;
const MAX_BACKUPS: u32 = 5;

/// Most verbose level that is written, 0 = nothing. Warn until `init`.
static THRESHOLD: AtomicU8 = AtomicU8::new(Level::Warn as u8);
static LOGGER: Mutex<Option<Logger>> = Mutex::new(None);

fn threshold_for(mode: LogMode) -> u8 {
    match mode {
        LogMode::Off => 0,
        LogMode::Classic => Level::Info as u8,
        LogMode::Debug => Level::Debug as u8,
        LogMode::Advanced => Level::Trace as u8,
    }
}

fn lock(logger: &Mutex<Option<Logger>>) -> MutexGuard<'_, Option<Logger>> {
    logger.lock().unwrap_or_else(PoisonError::into_inner)
}

struct Logger {
    /// `None` = console only.
    path: Option<PathBuf>,
    file: Option<File>,
    /// Size of the current file; drives rotation without a stat per line.
    bytes: u64,
    max_size: u64,
    max_backups: u32,
    console: bool,
    color: bool,
}

impl Logger {
    fn new(path: Option<PathBuf>, max_size: u64, max_backups: u32) -> Self {
        Logger {
            path,
            file: None,
            bytes: 0,
            max_size,
            max_backups,
            console: false,
            color: false,
        }
    }

    /// Opens the file (creating its directory) unless it is already open.
    fn open(&mut self) -> io::Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        if self.file.is_some() {
            return Ok(());
        }
        // The log holds client addresses and request paths, which can carry
        // tokens: for the owner and the group, not for every user of the
        // machine. An existing file or directory keeps the mode it has.
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o750)
                .create(dir)?;
        }
        let file = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o640)
            .open(path)?;
        self.bytes = file.metadata().map_or(0, |m| m.len());
        self.file = Some(file);
        Ok(())
    }

    /// `file.1` is the newest backup, `file.N` the oldest.
    fn rotate(&mut self) {
        if self.bytes < self.max_size {
            return;
        }
        let Some(path) = &self.path else { return };
        self.file = None;
        self.bytes = 0;
        // Failures are ignored: the next open picks up the real size again.
        if self.max_backups == 0 {
            let _ = fs::remove_file(path);
            return;
        }
        let _ = fs::remove_file(backup(path, self.max_backups));
        for i in (1..self.max_backups).rev() {
            let _ = fs::rename(backup(path, i), backup(path, i + 1));
        }
        let _ = fs::rename(path, backup(path, 1));
    }

    /// Writes one already formatted line, newline included.
    fn emit(&mut self, level: Level, line: &str) {
        if self.console {
            // Not println!: it panics when stdout is gone.
            let mut out = io::stdout().lock();
            let _ = if self.color {
                let text = line.strip_suffix('\n').unwrap_or(line);
                writeln!(out, "{}{text}{COLOR_RESET}", level.color())
            } else {
                out.write_all(line.as_bytes())
            };
        }
        self.rotate();
        if self.open().is_ok()
            && let Some(file) = &mut self.file
            && file.write_all(line.as_bytes()).is_ok()
        {
            self.bytes += line.len() as u64;
        }
    }
}

fn backup(path: &Path, n: u32) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{n}"));
    name.into()
}

/// Escapes control characters as the message is formatted and cuts it at
/// `MAX_MESSAGE`, so client-supplied text cannot forge or flood lines.
#[derive(Default)]
struct Message {
    text: String,
    full: bool,
}

/// Direction marks, embeddings, overrides and isolates, zero-width
/// characters, the byte order mark, and tag characters.
fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{061c}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{feff}'
            | '\u{e0000}'..='\u{e007f}'
    )
}

impl fmt::Write for Message {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for c in s.chars() {
            if self.full {
                break;
            }
            let before = self.text.len();
            match c {
                '\n' => self.text.push_str("\\n"),
                '\r' => self.text.push_str("\\r"),
                '\t' => self.text.push_str("\\t"),
                c if c.is_ascii_control() => write!(self.text, "\\x{:02x}", u32::from(c))?,
                // C1 controls and the Unicode line/paragraph separators.
                c if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') => {
                    write!(self.text, "\\u{{{:x}}}", u32::from(c))?
                }
                // Characters that change the direction text is shown in, or
                // show as nothing: a request path could make a line read as
                // something it does not say
                c if is_invisible(c) => write!(self.text, "\\u{{{:x}}}", u32::from(c))?,
                c => self.text.push(c),
            }
            if self.text.len() > MAX_MESSAGE {
                self.text.truncate(before);
                self.full = true;
            }
        }
        Ok(())
    }
}

/// Year, month and day of a day count since 1970-01-01 (proleptic Gregorian).
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    // Counts from 0000-03-01 so the leap day is the last day of a year.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + u64::from(month <= 2), month, day)
}

/// Stable per-thread number, assigned on a thread's first line.
fn thread_number() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    thread_local!(static NUMBER: u64 = NEXT.fetch_add(1, Ordering::Relaxed));
    NUMBER.try_with(|n| *n).unwrap_or(0)
}

/// `[YYYY-MM-DD HH:MM:SS.mmm] [LEVEL] [PID:n] [TID:n] [CATEGORY] message`, UTC.
fn format_line(since_epoch: Duration, level: Level, category: Category, message: &str) -> String {
    // getpid is a real syscall, so ask once.
    static PID: OnceLock<u32> = OnceLock::new();
    let pid = *PID.get_or_init(std::process::id);
    let secs = since_epoch.as_secs();
    let (year, month, day) = civil_from_days(secs / 86_400);
    format!(
        "[{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}.{:03}] [{}] [PID:{pid}] [TID:{}] [{}] {message}\n",
        secs / 3600 % 24,
        secs / 60 % 60,
        secs % 60,
        since_epoch.subsec_millis(),
        level.label(),
        thread_number(),
        category.label(),
    )
}

fn write_to(
    logger: &Mutex<Option<Logger>>,
    level: Level,
    category: Category,
    args: fmt::Arguments<'_>,
) {
    // Formatted before locking: a Display impl may itself log.
    let mut message = Message::default();
    // An error from a Display impl still leaves what it wrote so far.
    let _ = message.write_fmt(args);

    let mut guard = lock(logger);
    // Stamped under the lock so the file stays in time order.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let line = format_line(now, level, category, &message.text);
    match guard.as_mut() {
        Some(logger) => logger.emit(level, &line),
        None if level <= Level::Warn => {
            let _ = io::stderr().write_all(line.as_bytes());
        }
        None => {}
    }
}

/// Opens the log file and sets the level that `mode` stands for.
///
/// If the file cannot be opened the error is returned, but logging to the
/// console still works and the file is retried on later lines.
pub fn init(mode: LogMode, log_file: &str) -> io::Result<()> {
    let threshold = threshold_for(mode);
    let mut result = Ok(());
    {
        let mut guard = lock(&LOGGER);
        *guard = (threshold != 0).then(|| {
            let path = (!log_file.is_empty()).then(|| PathBuf::from(log_file));
            let mut logger = Logger::new(path, MAX_FILE_SIZE, MAX_BACKUPS);
            logger.console = true;
            logger.color = io::stdout().is_terminal();
            result = logger.open();
            logger
        });
        THRESHOLD.store(threshold, Ordering::Relaxed);
    }
    let (mode_name, level_name) = match mode {
        LogMode::Off => return result,
        LogMode::Classic => ("classic", "info"),
        LogMode::Debug => ("debug", "debug"),
        LogMode::Advanced => ("advanced", "trace"),
    };
    write(
        Level::Info,
        Category::General,
        format_args!("Logging system initialized [mode={mode_name}, level={level_name}]"),
    );
    result
}

/// Cheap check, so callers can skip building an expensive message.
pub fn enabled(level: Level) -> bool {
    level as u8 <= THRESHOLD.load(Ordering::Relaxed)
}

/// Writes one line. Use the macros below.
pub fn write(level: Level, category: Category, args: fmt::Arguments<'_>) {
    if enabled(level) {
        write_to(&LOGGER, level, category, args);
    }
}

/// Flushes and closes the log file.
pub fn shutdown() {
    let mut guard = lock(&LOGGER);
    // Back to the state before `init`; a logger that was off stays silent.
    if guard.take().is_some() {
        THRESHOLD.store(Level::Warn as u8, Ordering::Relaxed);
    }
    let _ = io::stdout().flush();
}

#[macro_export]
macro_rules! log_error {
    ($cat:expr, $($arg:tt)+) => {
        $crate::logging::write($crate::logging::Level::Error, $cat, format_args!($($arg)+))
    };
}
#[macro_export]
macro_rules! log_warn {
    ($cat:expr, $($arg:tt)+) => {
        $crate::logging::write($crate::logging::Level::Warn, $cat, format_args!($($arg)+))
    };
}
#[macro_export]
macro_rules! log_info {
    ($cat:expr, $($arg:tt)+) => {
        $crate::logging::write($crate::logging::Level::Info, $cat, format_args!($($arg)+))
    };
}
#[macro_export]
macro_rules! log_debug {
    ($cat:expr, $($arg:tt)+) => {
        if $crate::logging::enabled($crate::logging::Level::Debug) {
            $crate::logging::write($crate::logging::Level::Debug, $cat, format_args!($($arg)+))
        }
    };
}
#[macro_export]
macro_rules! log_trace {
    ($cat:expr, $($arg:tt)+) => {
        if $crate::logging::enabled($crate::logging::Level::Trace) {
            $crate::logging::write($crate::logging::Level::Trace, $cat, format_args!($($arg)+))
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("carbon-log-{}-{name}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn file_logger(path: &Path, max_size: u64, max_backups: u32) -> Mutex<Option<Logger>> {
        Mutex::new(Some(Logger::new(
            Some(path.to_owned()),
            max_size,
            max_backups,
        )))
    }

    fn escaped(s: &str) -> String {
        let mut message = Message::default();
        message.write_str(s).unwrap();
        message.text
    }

    #[test]
    fn line_format() {
        // 2024-02-29 23:59:58.007 UTC
        let time = Duration::from_millis(1_709_251_198_007);
        let line = format_line(time, Level::Warn, Category::Mod, "hello");
        let expected = format!(
            "[2024-02-29 23:59:58.007] [WARN ] [PID:{}] [TID:{}] [MOD] hello\n",
            std::process::id(),
            thread_number()
        );
        assert_eq!(line, expected);
    }

    #[test]
    fn civil_dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
        assert_eq!(civil_from_days(11_017), (2000, 3, 1));
        assert_eq!(civil_from_days(20_453), (2025, 12, 31));
        assert_eq!(civil_from_days(47_541), (2100, 3, 1));
    }

    #[test]
    fn levels_per_mode() {
        let levels = [
            Level::Error,
            Level::Warn,
            Level::Info,
            Level::Debug,
            Level::Trace,
        ];
        for (mode, written) in [
            (LogMode::Off, 0),
            (LogMode::Classic, 3),
            (LogMode::Debug, 4),
            (LogMode::Advanced, 5),
        ] {
            let threshold = threshold_for(mode);
            let count = levels.iter().filter(|&&l| l as u8 <= threshold).count();
            assert_eq!(count, written, "{mode:?}");
        }
    }

    #[test]
    fn control_characters_are_escaped() {
        assert_eq!(
            escaped("a\r\nb\tc\0\x1b[31m\x7f\u{85}\u{2028}é"),
            "a\\r\\nb\\tc\\x00\\x1b[31m\\x7f\\u{85}\\u{2028}é"
        );
    }

    #[test]
    fn characters_that_hide_or_turn_text_are_escaped() {
        // "evil" shown reversed after a right-to-left override, a zero-width
        // space, a byte order mark, a tag character
        assert_eq!(
            escaped("a\u{202e}live\u{2069}\u{200b}\u{feff}\u{e0041}\u{061c}b"),
            "a\\u{202e}live\\u{2069}\\u{200b}\\u{feff}\\u{e0041}\\u{61c}b"
        );
        // Ordinary text in any script is left alone
        assert_eq!(escaped("čaj שלום 日本"), "čaj שלום 日本");
    }

    #[test]
    fn a_new_log_file_is_not_for_everyone() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new("mode");
        let path = dir.0.join("logs/server.log");
        let logger = file_logger(&path, 1 << 20, 1);
        write_to(&logger, Level::Info, Category::General, format_args!("x"));
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path) & 0o137, 0, "{:o}", mode(&path));
        assert_eq!(mode(path.parent().unwrap()) & 0o027, 0);
    }

    #[test]
    fn long_messages_are_cut_on_a_boundary() {
        assert_eq!(escaped(&"x".repeat(10_000)).len(), MAX_MESSAGE);
        let cut = escaped(&format!("{}\nrest", "x".repeat(MAX_MESSAGE - 1)));
        assert_eq!(cut, "x".repeat(MAX_MESSAGE - 1));
    }

    #[test]
    fn rotation_keeps_the_newest_backups() {
        let dir = TempDir::new("rotate");
        let path = dir.0.join("sub/server.log");
        let logger = file_logger(&path, 1, 2);
        for i in 0..5 {
            write_to(
                &logger,
                Level::Info,
                Category::General,
                format_args!("n{i}"),
            );
        }
        let read = |p: PathBuf| fs::read_to_string(p).unwrap();
        assert!(read(path.clone()).ends_with("n4\n"));
        assert!(read(backup(&path, 1)).ends_with("n3\n"));
        assert!(read(backup(&path, 2)).ends_with("n2\n"));
        assert!(!backup(&path, 3).exists());
    }

    #[test]
    fn rotation_without_backups_and_existing_size() {
        let dir = TempDir::new("nobackup");
        let path = dir.0.join("server.log");
        fs::write(&path, "old content\n").unwrap();
        let logger = file_logger(&path, 8, 0);
        // The first line appends and learns the size, the second rotates.
        write_to(&logger, Level::Info, Category::General, format_args!("a"));
        assert!(
            fs::read_to_string(&path)
                .unwrap()
                .starts_with("old content")
        );
        write_to(&logger, Level::Info, Category::General, format_args!("b"));
        assert_eq!(fs::read_to_string(&path).unwrap().lines().count(), 1);
        assert!(!backup(&path, 1).exists());
    }

    #[test]
    fn concurrent_writers_produce_whole_lines() {
        let dir = TempDir::new("threads");
        let path = dir.0.join("server.log");
        let logger = file_logger(&path, MAX_FILE_SIZE, MAX_BACKUPS);
        let payload = "y".repeat(500);
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    for _ in 0..200 {
                        let args = format_args!("{payload}\nend");
                        write_to(&logger, Level::Info, Category::Http, args);
                    }
                });
            }
        });
        let text = fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 1600);
        let tail = format!("[HTTP] {payload}\\nend");
        assert!(
            text.lines()
                .all(|l| l.starts_with('[') && l.ends_with(&tail))
        );
    }

    #[test]
    fn poisoned_lock_is_recovered() {
        let logger = Mutex::new(None);
        let _ = std::thread::scope(|s| {
            s.spawn(|| {
                let _guard = logger.lock();
                panic!("poison");
            })
            .join()
        });
        assert!(logger.is_poisoned());
        write_to(&logger, Level::Error, Category::General, format_args!("ok"));
    }

    // The only test that touches the global logger.
    #[test]
    fn global_lifecycle() {
        let dir = TempDir::new("global");
        let path = dir.0.join("logs/server.log");
        let file = path.to_str().unwrap();

        assert!(enabled(Level::Error) && enabled(Level::Warn));
        assert!(!enabled(Level::Info));
        crate::log_error!(Category::General, "before init");
        crate::log_info!(Category::General, "dropped");
        shutdown();

        init(LogMode::Off, file).unwrap();
        crate::log_error!(Category::General, "off");
        assert!(!enabled(Level::Error));
        assert!(!path.parent().unwrap().exists());
        shutdown();
        assert!(!enabled(Level::Error));

        init(LogMode::Classic, file).unwrap();
        init(LogMode::Classic, file).unwrap();
        crate::log_info!(Category::Security, "shown {}", 1);
        crate::log_debug!(Category::Security, "hidden");
        shutdown();
        shutdown();
        crate::log_info!(Category::General, "after shutdown");

        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("initialized [mode=classic, level=info]"));
        assert!(text.contains("[INFO ]") && text.contains("[SECURITY] shown 1"));
        assert!(!text.contains("hidden") && !text.contains("after shutdown"));

        // A directory cannot be opened as a log file.
        assert!(init(LogMode::Classic, dir.0.to_str().unwrap()).is_err());
        shutdown();
    }
}
