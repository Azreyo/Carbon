//! server.conf: the same keys, defaults and validation as the C server
//! (src/config_parser.c, src/server_config.c).

use std::path::Path;

/// Log verbosity selected with `log_mode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogMode {
    Off,
    Classic,
    Debug,
    Advanced,
}

/// One `proxy_pass = <prefix> http://host[:port][/path]` line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyRoute {
    pub prefix: String,
    pub host: String,
    pub port: u16,
    /// Replaces the prefix in the forwarded target; empty = forward unchanged.
    pub path: String,
}

pub const PROXY_MAX_ROUTES: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub port: u16,
    pub https_port: u16,
    pub use_https: bool,
    pub log_file: String,
    /// 0 = pick automatically from the CPU count.
    pub max_threads: usize,
    pub running: bool,
    pub server_name: String,
    pub log_mode: LogMode,
    pub enable_http2: bool,
    pub enable_websocket: bool,
    pub www_path: String,
    pub max_connections: usize,
    pub ssl_cert_path: String,
    pub ssl_key_path: String,
    pub proxy_routes: Vec<ProxyRoute>,
    /// Seconds a backend may take to connect or to send more data.
    pub proxy_timeout: u64,
    /// Largest request body (bytes) forwarded to a backend.
    pub proxy_max_body: u64,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            port: 8080,
            https_port: 443,
            use_https: false,
            log_file: "log/server.log".into(),
            max_threads: 0,
            running: true,
            server_name: "127.0.0.1".into(),
            log_mode: LogMode::Classic,
            enable_http2: false,
            enable_websocket: false,
            www_path: "www".into(),
            max_connections: 1024,
            ssl_cert_path: "ssl/cert/cert.pem".into(),
            ssl_key_path: "ssl/key/key.key".into(),
            proxy_routes: Vec::new(),
            proxy_timeout: 60,
            proxy_max_body: 10 * 1024 * 1024,
        }
    }
}

/// Reads a config file on top of the defaults.
pub fn load(_path: &Path) -> Result<Config, String> {
    unimplemented!("ported from config_parser.c")
}
