//! Carbon kernel: the trusted part of the server. Everything a web server
//! needs to run lives here; everything else is a mod.

pub mod config;
pub mod http;
pub mod logging;
pub mod mods;
pub mod net;
pub mod rate_limit;
pub mod route;
pub mod sandbox;
pub mod services;
