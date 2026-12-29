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
///
/// A file that cannot be read is not an error: the defaults are used, as in C.
pub fn load(path: &Path) -> Result<Config, String> {
    match std::fs::read(path) {
        Ok(content) => parse(&content),
        Err(error) => {
            eprintln!("Error opening config file {}: {error}", path.display());
            eprintln!("Using default configuration.");
            Ok(Config::default())
        }
    }
}

/// A numeric setting as written, with its line. Only the value that survives to
/// the end of the file is range checked, so a later line can correct it.
#[derive(Clone, Copy)]
struct Number {
    key: &'static str,
    value: i64,
    line: usize,
}

impl Number {
    fn new(key: &'static str) -> Self {
        Number {
            key,
            value: 0,
            line: 0,
        }
    }

    fn set(&mut self, text: &str, line: usize) {
        self.value = leading_int(text);
        self.line = line;
    }

    /// Overwrites `target` if the key was present in the file.
    fn apply<T: TryFrom<i64>>(self, target: &mut T, min: i64, max: i64) -> Result<(), String> {
        if self.line == 0 {
            return Ok(());
        }
        match T::try_from(self.value) {
            Ok(value) if (min..=max).contains(&self.value) => {
                *target = value;
                Ok(())
            }
            _ => Err(format!(
                "{} on line {} must be between {min} and {max}",
                self.key, self.line
            )),
        }
    }
}

fn parse(content: &[u8]) -> Result<Config, String> {
    let mut config = Config::default();
    let mut port = Number::new("port");
    let mut https_port = Number::new("https_port");
    let mut max_threads = Number::new("max_threads");
    let mut max_connections = Number::new("max_connections");
    let mut proxy_timeout = Number::new("proxy_timeout");
    let mut proxy_max_body = Number::new("proxy_max_body");

    for (index, raw) in content.split(|&b| b == b'\n').enumerate() {
        let number = index + 1;
        // C string handling ends a line at the first CR or NUL.
        let end = raw.iter().position(|&b| b == b'\r' || b == 0);
        let text = String::from_utf8_lossy(&raw[..end.unwrap_or(raw.len())]);
        let line = trim(&text);
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }

        let Some((key, value)) = line.split_once('=').or_else(|| line.split_once(' ')) else {
            eprintln!("Warning: Invalid config line {number}: {line}");
            continue;
        };
        let key = trim(key);
        let value = unquote(trim(value));
        if value.contains(char::REPLACEMENT_CHARACTER) {
            eprintln!("Warning: value of '{key}' on line {number} is not valid UTF-8");
        }

        match key.to_ascii_lowercase().as_str() {
            "port" => port.set(value, number),
            "https_port" => https_port.set(value, number),
            "use_https" => config.use_https = parse_bool(value),
            "log_file" => config.log_file = value.into(),
            "max_threads" => max_threads.set(value, number),
            "running" => {
                config.running = parse_bool(value);
                if !config.running {
                    return Err(format!(
                        "running is false on line {number}, cannot run the server"
                    ));
                }
            }
            "server_name" => {
                config.server_name = value.into();
                if value == "Your_domain/IP" {
                    eprintln!(
                        "WARNING: server_name is set to default\nPlease set server_name in \
                         server.conf to the server's IP address or domain name for proper \
                         operation."
                    );
                }
            }
            "log_mode" => config.log_mode = parse_log_mode(value),
            // Backwards compatibility with the old boolean switch.
            "verbose" => {
                config.log_mode = if parse_bool(value) {
                    LogMode::Classic
                } else {
                    LogMode::Off
                };
            }
            "enable_http2" => config.enable_http2 = parse_bool(value),
            "enable_websocket" => config.enable_websocket = parse_bool(value),
            "www_path" => config.www_path = value.into(),
            "max_connections" => max_connections.set(value, number),
            "ssl_cert_path" => config.ssl_cert_path = value.into(),
            "ssl_key_path" => config.ssl_key_path = value.into(),
            "proxy_pass" => {
                if config.proxy_routes.len() >= PROXY_MAX_ROUTES {
                    return Err(format!(
                        "more than {PROXY_MAX_ROUTES} proxy_pass lines (line {number})"
                    ));
                }
                let route = parse_proxy_pass(value).ok_or_else(|| {
                    format!(
                        "invalid proxy_pass on line {number}: expected \
                         \"<prefix> http://host[:port][/path]\""
                    )
                })?;
                config.proxy_routes.push(route);
            }
            "proxy_timeout" => proxy_timeout.set(value, number),
            "proxy_max_body" => proxy_max_body.set(value, number),
            _ => eprintln!("Warning: Unknown config option '{key}' on line {number}"),
        }
    }

    if config.enable_http2 && !config.use_https {
        return Err("enable_http2 requires use_https = true".into());
    }
    let int_max = i64::from(i32::MAX);
    proxy_timeout.apply(&mut config.proxy_timeout, 1, 3600)?;
    proxy_max_body.apply(&mut config.proxy_max_body, 0, i64::MAX)?;
    port.apply(&mut config.port, 1, 65535)?;
    https_port.apply(&mut config.https_port, 1, 65535)?;
    max_threads.apply(&mut config.max_threads, 0, int_max)?;
    max_connections.apply(&mut config.max_connections, 0, int_max)?;
    Ok(config)
}

/// The set C's `isspace` accepts; unlike `is_ascii_whitespace` it has `\x0B`.
fn is_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\x0B' | '\x0C' | '\r')
}

fn trim(text: &str) -> &str {
    text.trim_matches(is_space)
}

fn unquote(value: &str) -> &str {
    for quote in ['"', '\''] {
        if let Some(rest) = value.strip_prefix(quote) {
            if rest.is_empty() {
                return rest;
            }
            if let Some(inner) = rest.strip_suffix(quote) {
                return inner;
            }
        }
    }
    value
}

/// `strtol` in base 10: leading digits only, 0 if there are none, saturating.
fn leading_int(text: &str) -> i64 {
    let text = text.trim_start_matches(is_space);
    let (negative, digits) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    digits
        .bytes()
        .take_while(u8::is_ascii_digit)
        .fold(0i64, |total, byte| {
            let digit = i64::from(byte - b'0');
            let total = total.saturating_mul(10);
            if negative {
                total.saturating_sub(digit)
            } else {
                total.saturating_add(digit)
            }
        })
}

fn parse_bool(value: &str) -> bool {
    ["true", "yes", "on", "1"]
        .iter()
        .any(|word| value.eq_ignore_ascii_case(word))
}

/// Anything unrecognised means classic.
fn parse_log_mode(value: &str) -> LogMode {
    match value.to_ascii_lowercase().as_str() {
        "off" | "0" => LogMode::Off,
        "debug" => LogMode::Debug,
        "advanced" => LogMode::Advanced,
        _ => LogMode::Classic,
    }
}

/// Parses `<prefix> http://host[:port][/path]`. The length limits are the C buffers.
fn parse_proxy_pass(value: &str) -> Option<ProxyRoute> {
    let mut words = value.split(is_space).filter(|word| !word.is_empty());
    let (prefix, url) = (words.next()?, words.next()?);
    if words.next().is_some() || prefix.len() > 127 || url.len() > 299 {
        return None;
    }
    if !prefix.starts_with('/') || prefix.contains(['?', '#']) {
        return None;
    }
    let (scheme, rest) = url.split_at_checked(7)?;
    if !scheme.eq_ignore_ascii_case("http://") {
        return None;
    }

    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, port.parse::<u16>().ok()?),
        None => (authority, 80),
    };
    if host.is_empty() || host.len() > 127 || port == 0 {
        return None;
    }
    if path.len() > 127 || path.contains(['?', '#']) {
        return None;
    }

    Some(ProxyRoute {
        prefix: prefix.into(),
        host: host.into(),
        port,
        path: path.into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(text: &str) -> Config {
        match parse(text.as_bytes()) {
            Ok(config) => config,
            Err(error) => panic!("{text:?} was rejected: {error}"),
        }
    }

    fn err(text: &str) -> String {
        match parse(text.as_bytes()) {
            Ok(_) => panic!("{text:?} was accepted"),
            Err(error) => error,
        }
    }

    #[test]
    fn absent_keys_keep_defaults() {
        assert_eq!(ok(""), Config::default());
        assert_eq!(ok("\n  # port = 1\n\t; port = 2\n   \n"), Config::default());
    }

    #[test]
    fn every_key() {
        let config = ok("port = 81\nhttps_port = 8443\nuse_https = true\n\
             log_file = a.log\nmax_threads = 7\nrunning = true\nserver_name = example.org\n\
             log_mode = advanced\nenable_http2 = true\nenable_websocket = true\n\
             www_path = site\nmax_connections = 99\nssl_cert_path = c.pem\n\
             ssl_key_path = k.pem\nproxy_pass = /api/ http://backend:3000/v1/\n\
             proxy_timeout = 5\nproxy_max_body = 12\n");
        let expected = Config {
            port: 81,
            https_port: 8443,
            use_https: true,
            log_file: "a.log".into(),
            max_threads: 7,
            running: true,
            server_name: "example.org".into(),
            log_mode: LogMode::Advanced,
            enable_http2: true,
            enable_websocket: true,
            www_path: "site".into(),
            max_connections: 99,
            ssl_cert_path: "c.pem".into(),
            ssl_key_path: "k.pem".into(),
            proxy_routes: vec![ProxyRoute {
                prefix: "/api/".into(),
                host: "backend".into(),
                port: 3000,
                path: "/v1/".into(),
            }],
            proxy_timeout: 5,
            proxy_max_body: 12,
        };
        assert_eq!(config, expected);
    }

    #[test]
    fn sample_config() {
        let config = ok(include_str!("../../server.conf"));
        assert_eq!(config.server_name, "Your_domain/IP");
        assert_eq!(config.port, 8080);
        assert!(config.proxy_routes.is_empty());
    }

    #[test]
    fn syntax() {
        assert_eq!(ok("PORT=81").port, 81);
        assert_eq!(ok("port 81\r\n").port, 81);
        assert_eq!(ok("\x0B port\t=\t81 \x0C").port, 81);
        assert_eq!(ok("port = \"81\"").port, 81);
        assert_eq!(ok("www_path = ' a b '").www_path, " a b ");
        assert_eq!(ok("www_path = \"a'").www_path, "\"a'");
        assert_eq!(ok("www_path = \"").www_path, "");
        assert_eq!(ok("www_path =").www_path, "");
        assert_eq!(ok("www_path = a=b # c").www_path, "a=b # c");
        assert_eq!(ok("port = 81\nport = 82").port, 82);
    }

    #[test]
    fn ignored_lines() {
        let text = "port\nport\t81\nnonsense = 1\n= 5\n";
        assert_eq!(ok(text), Config::default());
    }

    #[test]
    fn non_utf8_and_long_comments_are_harmless() {
        assert_eq!(parse(b"# \xff\nport = 81\n").map(|c| c.port), Ok(81));
        let text = format!("#{}running = false\n", " ".repeat(600));
        assert_eq!(ok(&text), Config::default());
    }

    #[test]
    fn booleans() {
        for word in ["true", "TRUE", "yes", "Yes", "on", "ON", "1"] {
            assert!(ok(&format!("use_https = {word}")).use_https, "{word}");
        }
        for word in ["false", "no", "off", "0", "2", "enabled", ""] {
            let text = format!("use_https = true\nuse_https = {word}");
            assert!(!ok(&text).use_https, "{word}");
        }
    }

    #[test]
    fn log_modes_and_verbose() {
        let cases = [
            ("off", LogMode::Off),
            ("0", LogMode::Off),
            ("classic", LogMode::Classic),
            ("true", LogMode::Classic),
            ("yes", LogMode::Classic),
            ("1", LogMode::Classic),
            ("DEBUG", LogMode::Debug),
            ("Advanced", LogMode::Advanced),
            ("what", LogMode::Classic),
        ];
        for (word, mode) in cases {
            assert_eq!(ok(&format!("log_mode = {word}")).log_mode, mode, "{word}");
        }
        assert_eq!(ok("verbose = on").log_mode, LogMode::Classic);
        assert_eq!(ok("verbose = no").log_mode, LogMode::Off);
    }

    #[test]
    fn running_false_stops_at_once() {
        assert!(err("running = false\nrunning = true").contains("line 1"));
    }

    #[test]
    fn repeated_proxy_pass() {
        let routes = ok("proxy_pass = /a http://one\n\
             proxy_pass = /b  HTTP://10.0.0.1:+81/x\n\
             proxy_pass = /a http://two:65535\n")
        .proxy_routes;
        let summary: Vec<_> = routes
            .iter()
            .map(|r| (r.prefix.as_str(), r.host.as_str(), r.port, r.path.as_str()))
            .collect();
        assert_eq!(
            summary,
            [
                ("/a", "one", 80, ""),
                ("/b", "10.0.0.1", 81, "/x"),
                ("/a", "two", 65535, ""),
            ]
        );
    }

    #[test]
    fn malformed_proxy_pass() {
        let long_prefix = format!("/{} http://h", "a".repeat(127));
        let long_host = format!("/a http://{}", "h".repeat(128));
        let long_path = format!("/a http://h/{}", "p".repeat(127));
        let values = [
            "",
            "/a",
            "/a http://h extra",
            "a http://h",
            "/a?x http://h",
            "/a#x http://h",
            "/a https://h",
            "/a http:/",
            "/a http:/é",
            "/a http://",
            "/a http:///p",
            "/a http://:80",
            "/a http://h:",
            "/a http://h:/p",
            "/a http://h:0",
            "/a http://h:-1",
            "/a http://h:65536",
            "/a http://h:8x",
            "/a http://h:1:2",
            "/a http://h/p?q",
            "/a http://h/p#f",
            &long_prefix,
            &long_host,
            &long_path,
        ];
        for value in values {
            let error = err(&format!("\nproxy_pass = {value}"));
            assert!(error.contains("proxy_pass on line 2"), "{value}: {error}");
        }
    }

    #[test]
    fn route_limit() {
        let line = "proxy_pass = /a http://h\n";
        assert_eq!(
            ok(&line.repeat(PROXY_MAX_ROUTES)).proxy_routes.len(),
            PROXY_MAX_ROUTES
        );
        assert!(err(&line.repeat(PROXY_MAX_ROUTES + 1)).contains("line 17"));
    }

    #[test]
    fn numbers_out_of_range() {
        for text in [
            "port = 0",
            "port = 65536",
            "port = -1",
            "port = abc",
            "port = 4294967297",
            "https_port = 0",
            "https_port = 70000",
            "max_threads = -1",
            "max_threads = 2147483648",
            "max_connections = -1",
            "max_connections = 99999999999999999999",
            "proxy_timeout = 0",
            "proxy_timeout = 3601",
            "proxy_max_body = -1",
            "proxy_max_body = -99999999999999999999",
        ] {
            let key = text.split(' ').next().unwrap_or(text);
            let error = err(text);
            assert!(error.contains(&format!("{key} on line 1")), "{error}");
        }
    }

    #[test]
    fn numbers_read_like_strtol() {
        assert_eq!(ok("port = 81abc").port, 81);
        assert_eq!(ok("port = \" +81\"").port, 81);
        assert_eq!(ok("max_threads = abc").max_threads, 0);
        assert_eq!(ok("max_connections =").max_connections, 0);
        assert_eq!(ok("proxy_max_body = 0").proxy_max_body, 0);
        let huge = ok("proxy_max_body = 99999999999999999999").proxy_max_body;
        assert_eq!(huge, i64::MAX as u64);
        assert_eq!(ok("proxy_timeout = 1").proxy_timeout, 1);
        assert_eq!(ok("proxy_timeout = 3600").proxy_timeout, 3600);
    }

    #[test]
    fn only_the_final_number_is_checked() {
        assert_eq!(ok("port = 0\nport = 81").port, 81);
        assert!(err("port = 81\nport = 0").contains("line 2"));
    }

    #[test]
    fn http2_needs_https() {
        assert!(err("enable_http2 = true").contains("use_https"));
        assert!(ok("enable_http2 = true\nuse_https = true").enable_http2);
    }

    #[test]
    fn load_reads_a_file_and_tolerates_a_missing_one() {
        let path = std::env::temp_dir().join(format!("carbon-config-{}.conf", std::process::id()));
        assert_eq!(load(&path), Ok(Config::default()));
        assert!(std::fs::write(&path, "port = 81\n").is_ok());
        let loaded = load(&path);
        assert!(std::fs::remove_file(&path).is_ok());
        assert_eq!(loaded.map(|c| c.port), Ok(81));
    }
}
