//! Logging: levels, categories, one line per event, rotation by size
//! (port of src/logging.c).

use std::fmt;
use std::io;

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

/// Opens the log file and sets the level that `mode` stands for.
pub fn init(_mode: LogMode, _log_file: &str) -> io::Result<()> {
    unimplemented!()
}

/// Cheap check, so callers can skip building an expensive message.
pub fn enabled(_level: Level) -> bool {
    unimplemented!()
}

/// Writes one line. Use the macros below.
pub fn write(_level: Level, _category: Category, _args: fmt::Arguments<'_>) {
    unimplemented!()
}

/// Flushes and closes the log file.
pub fn shutdown() {
    unimplemented!()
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
