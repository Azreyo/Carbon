//! Carbon kernel: the trusted part of the server. Everything a web server
//! needs to run lives here; everything else is a mod.

pub mod config;
pub mod logging;
pub mod rate_limit;
pub mod services;
