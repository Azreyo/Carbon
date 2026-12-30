//! server.conf: the same keys, defaults and validation as the C server
//! (src/config_parser.c, src/server_config.c).

use crate::mods::api::Caps;
use std::net::IpAddr;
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
    /// Index into `Config::upstreams` when the host names a group of backends.
    pub upstream: Option<usize>,
}

/// How a group of backends shares the requests (`upstream_policy`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Balance {
    /// Each backend in turn.
    #[default]
    RoundRobin,
    /// The backend with the fewest requests in flight.
    LeastConnections,
}

/// A named group of backends (`upstream`) that a `proxy_pass` can point at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Upstream {
    pub name: String,
    /// Host and port of each backend.
    pub servers: Vec<(String, u16)>,
    pub balance: Balance,
    /// Path of the periodic health check (`upstream_check`); none = no checks.
    pub check: Option<String>,
}

pub const PROXY_MAX_ROUTES: usize = 16;
pub const MAX_UPSTREAMS: usize = 16;
/// Most addresses `trusted_proxy` may name.
pub const MAX_TRUSTED_PROXIES: usize = 16;
pub const MAX_UPSTREAM_SERVERS: usize = 16;
pub const MAX_MODS: usize = 32;
pub const MAX_MOD_ROUTES: usize = 64;

/// Whether the kernel confines itself (`sandbox`), see `sandbox.rs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sandbox {
    Off,
    /// As much as the running system can enforce.
    On,
    /// All of it, or the server does not start.
    Required,
}

/// What happens to a mod instance whose memory looks like a leak.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeakAction {
    /// Only log it.
    Warn,
    /// Log it and replace the instance with a fresh one.
    Recycle,
}

/// The limits a mod runs under. The `mod_*` keys set them for every mod, or
/// for one mod when the value starts with its name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModLimits {
    /// Most linear memory one instance may have, in bytes.
    pub memory_limit: u64,
    /// CPU time one request may use, in milliseconds.
    pub cpu_ms: u32,
    /// Instances kept per mod, which is also its concurrency; 0 = one per CPU.
    pub instances: u32,
    /// Requests after which an instance is replaced; 0 = never.
    pub max_requests: u64,
    pub leak_action: LeakAction,
    /// Largest request body handed to the mod, in bytes.
    pub max_body: u64,
    /// Largest response body the mod may build, in bytes.
    pub max_response: u64,
    /// Most kernel memory holding the mod's request and response bodies at
    /// one time, in bytes. Requests over it get a 503.
    pub buffer_limit: u64,
    /// Most kernel memory holding the mod's key-value data, in bytes.
    pub kv_limit: u64,
}

impl Default for ModLimits {
    fn default() -> Self {
        ModLimits {
            memory_limit: 16 << 20,
            cpu_ms: 50,
            instances: 0,
            max_requests: 10_000,
            leak_action: LeakAction::Recycle,
            max_body: 1 << 20,
            max_response: 1 << 20,
            buffer_limit: 32 << 20,
            kv_limit: 1 << 20,
        }
    }
}

/// One `mod = <name> <file.wasm>` line with everything that refers to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModConfig {
    pub name: String,
    pub path: String,
    /// From `mod_allow = <name> <capability>[,<capability>...]`.
    pub caps: Caps,
    pub limits: ModLimits,
}

/// One `mod_route = <prefix> <name>` line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModRoute {
    pub prefix: String,
    /// Index into `Config::mods`.
    pub module: usize,
}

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
    pub sandbox: Sandbox,
    pub www_path: String,
    pub max_connections: usize,
    pub ssl_cert_path: String,
    pub ssl_key_path: String,
    pub proxy_routes: Vec<ProxyRoute>,
    /// Seconds a backend may take to connect or to send more data.
    pub proxy_timeout: u64,
    /// Largest request body (bytes) forwarded to a backend.
    pub proxy_max_body: u64,
    pub upstreams: Vec<Upstream>,
    /// Proxies in front of this server (`trusted_proxy`): on their
    /// connections the client is the one `X-Forwarded-For` names.
    pub trusted_proxies: Vec<IpAddr>,
    pub mods: Vec<ModConfig>,
    pub mod_routes: Vec<ModRoute>,
    /// WebSocket connections under a prefix go to a mod (`ws_route`).
    pub ws_routes: Vec<ModRoute>,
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
            sandbox: Sandbox::On,
            www_path: "www".into(),
            max_connections: 1024,
            ssl_cert_path: "ssl/cert/cert.pem".into(),
            ssl_key_path: "ssl/key/key.key".into(),
            proxy_routes: Vec::new(),
            proxy_timeout: 60,
            proxy_max_body: 10 * 1024 * 1024,
            upstreams: Vec::new(),
            trusted_proxies: Vec::new(),
            mods: Vec::new(),
            mod_routes: Vec::new(),
            ws_routes: Vec::new(),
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
    // Lines about mods refer to each other by name and may come in any order,
    // so they are kept as written and put together after the loop.
    // Whether each proxy_pass line gave a port
    let mut proxy_ports: Vec<bool> = Vec::new();
    let mut upstream_options: Vec<(String, String, usize)> = Vec::new();
    let mut mod_routes: Vec<(String, usize)> = Vec::new();
    let mut ws_routes: Vec<(String, usize)> = Vec::new();
    let mut mod_allows: Vec<(String, usize)> = Vec::new();
    let mut mod_limits: Vec<(String, String, usize)> = Vec::new();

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
            // A typo must not switch the sandbox off
            "sandbox" => {
                config.sandbox = match value.to_ascii_lowercase().as_str() {
                    "on" | "true" | "yes" | "1" => Sandbox::On,
                    "off" | "false" | "no" | "0" => Sandbox::Off,
                    "required" => Sandbox::Required,
                    _ => {
                        return Err(format!(
                            "sandbox on line {number} must be on, off or required"
                        ));
                    }
                };
            }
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
                let (route, with_port) = parse_proxy_pass(value).ok_or_else(|| {
                    format!(
                        "invalid proxy_pass on line {number}: expected \
                         \"<prefix> http://host[:port][/path]\""
                    )
                })?;
                config.proxy_routes.push(route);
                proxy_ports.push(with_port);
            }
            "upstream" => add_upstream(&mut config.upstreams, value, number)?,
            "upstream_policy" | "upstream_check" => {
                upstream_options.push((key.to_ascii_lowercase(), value.into(), number));
            }
            "trusted_proxy" => add_trusted_proxies(&mut config.trusted_proxies, value, number)?,
            "proxy_timeout" => proxy_timeout.set(value, number),
            "proxy_max_body" => proxy_max_body.set(value, number),
            "mod" => {
                let (name, path) = two_words(value).ok_or_else(|| {
                    format!("invalid mod on line {number}: expected \"<name> <file.wasm>\"")
                })?;
                if !valid_mod_name(name) {
                    return Err(format!(
                        "invalid mod name '{name}' on line {number}: use 1 to 32 of a-z, 0-9, _ and -"
                    ));
                }
                if config.mods.iter().any(|m| m.name == name) {
                    return Err(format!("mod '{name}' is defined twice (line {number})"));
                }
                if config.mods.len() >= MAX_MODS {
                    return Err(format!("more than {MAX_MODS} mod lines (line {number})"));
                }
                config.mods.push(ModConfig {
                    name: name.into(),
                    path: path.into(),
                    caps: Caps::default(),
                    limits: ModLimits::default(),
                });
            }
            "mod_route" => mod_routes.push((value.into(), number)),
            "ws_route" => ws_routes.push((value.into(), number)),
            "mod_allow" => mod_allows.push((value.into(), number)),
            "mod_memory_limit" | "mod_cpu_ms" | "mod_instances" | "mod_max_requests"
            | "mod_leak_action" | "mod_max_body" | "mod_max_response" | "mod_buffer_limit"
            | "mod_kv_limit" => {
                mod_limits.push((key.to_ascii_lowercase(), value.into(), number));
            }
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
    finish_upstreams(&mut config, &upstream_options, &proxy_ports)?;
    finish_mods(
        &mut config,
        &mod_routes,
        &ws_routes,
        &mod_allows,
        &mod_limits,
    )?;
    Ok(config)
}

/// Reads `upstream = <name> <host[:port]> ...`. Lines with one name add up.
/// `trusted_proxy = <address> [<address> ...]`; lines add up. Only the
/// addresses of single machines: a name or a network could come to cover a
/// machine nobody meant to believe.
fn add_trusted_proxies(list: &mut Vec<IpAddr>, value: &str, line: usize) -> Result<(), String> {
    if value.trim().is_empty() {
        return Err(format!("trusted_proxy on line {line} names no address"));
    }
    for word in value.split_ascii_whitespace() {
        let address: IpAddr = word.parse().map_err(|_| {
            format!(
                "invalid trusted_proxy on line {line}: '{word}' is not an IP address \
                 (names and networks are not accepted)"
            )
        })?;
        let address = address.to_canonical();
        if address.is_unspecified() {
            return Err(format!(
                "invalid trusted_proxy on line {line}: {word} is not the address of a machine"
            ));
        }
        if list.contains(&address) {
            continue;
        }
        if list.len() >= MAX_TRUSTED_PROXIES {
            return Err(format!(
                "more than {MAX_TRUSTED_PROXIES} trusted_proxy addresses (line {line})"
            ));
        }
        list.push(address);
    }
    Ok(())
}

fn add_upstream(upstreams: &mut Vec<Upstream>, value: &str, line: usize) -> Result<(), String> {
    let mut words = value.split(is_space).filter(|word| !word.is_empty());
    let name = words.next().unwrap_or_default();
    if !valid_mod_name(name) {
        return Err(format!(
            "invalid upstream on line {line}: expected \"<name> <host[:port]> ...\", \
             the name being 1 to 32 of a-z, 0-9, _ and -"
        ));
    }
    let index = match upstreams.iter().position(|group| group.name == name) {
        Some(index) => index,
        None if upstreams.len() >= MAX_UPSTREAMS => {
            return Err(format!("more than {MAX_UPSTREAMS} upstreams (line {line})"));
        }
        None => {
            upstreams.push(Upstream {
                name: name.into(),
                servers: Vec::new(),
                balance: Balance::default(),
                check: None,
            });
            upstreams.len() - 1
        }
    };
    let servers = &mut upstreams[index].servers;
    let before = servers.len();
    for word in words {
        let (host, port) = match word.split_once(':') {
            Some((host, port)) => (host, port.parse::<u16>().ok().filter(|&port| port != 0)),
            None => (word, Some(80)),
        };
        let port = port.filter(|_| !host.is_empty() && host.len() <= 127 && !host.contains('/'));
        let Some(port) = port else {
            return Err(format!(
                "invalid backend '{word}' in the upstream on line {line}: expected host[:port]"
            ));
        };
        if servers.len() >= MAX_UPSTREAM_SERVERS {
            return Err(format!(
                "more than {MAX_UPSTREAM_SERVERS} backends in upstream '{name}' (line {line})"
            ));
        }
        servers.push((host.into(), port));
    }
    if servers.len() == before {
        return Err(format!("the upstream on line {line} names no backend"));
    }
    Ok(())
}

/// Applies the options of upstreams and connects the proxy routes to them,
/// once every line has been read.
fn finish_upstreams(
    config: &mut Config,
    options: &[(String, String, usize)],
    proxy_ports: &[bool],
) -> Result<(), String> {
    fn set(group: &mut Upstream, key: &str, value: &str, line: usize) -> Result<(), String> {
        if key == "upstream_policy" {
            group.balance = match value {
                "round_robin" => Balance::RoundRobin,
                "least_connections" => Balance::LeastConnections,
                _ => {
                    return Err(format!(
                        "invalid upstream_policy on line {line}: \
                         use round_robin or least_connections"
                    ));
                }
            };
        } else if value == "off" {
            group.check = None;
        } else {
            let usable = value.starts_with('/')
                && value.len() <= 127
                && value.bytes().all(|b| b.is_ascii_graphic());
            if !usable {
                return Err(format!(
                    "invalid upstream_check on line {line}: use a path that starts with / or off"
                ));
            }
            group.check = Some(value.into());
        }
        Ok(())
    }

    // An option without a name is for every upstream, one with a name for that one
    for named in [false, true] {
        for (key, value, line) in options {
            match (two_words(value), named) {
                (None, false) => {
                    for group in &mut config.upstreams {
                        set(group, key, value, *line)?;
                    }
                }
                (Some((name, value)), true) => {
                    let group = config
                        .upstreams
                        .iter_mut()
                        .find(|group| group.name == name)
                        .ok_or_else(|| {
                            format!(
                                "line {line} names the upstream '{name}', \
                                 which no upstream line defines"
                            )
                        })?;
                    set(group, key, value, *line)?;
                }
                _ => {}
            }
        }
    }

    let mut used = vec![false; config.upstreams.len()];
    for (route, &with_port) in config.proxy_routes.iter_mut().zip(proxy_ports) {
        let Some(index) = config
            .upstreams
            .iter()
            .position(|group| group.name == route.host)
        else {
            continue;
        };
        if with_port {
            return Err(format!(
                "proxy_pass {}: '{}' is an upstream, which takes no port",
                route.prefix, route.host
            ));
        }
        route.upstream = Some(index);
        used[index] = true;
    }
    for (group, used) in config.upstreams.iter().zip(used) {
        if !used {
            eprintln!("Warning: no proxy_pass uses the upstream '{}'", group.name);
        }
    }
    Ok(())
}

/// Puts the lines about mods together once every line has been read.
fn finish_mods(
    config: &mut Config,
    routes: &[(String, usize)],
    ws_routes: &[(String, usize)],
    allows: &[(String, usize)],
    limits: &[(String, String, usize)],
) -> Result<(), String> {
    let index_of = |mods: &[ModConfig], name: &str, line: usize| {
        mods.iter()
            .position(|m| m.name == name)
            .ok_or_else(|| format!("line {line} names the mod '{name}', which no mod line defines"))
    };

    // A limit without a mod name is the default for all mods...
    let mut defaults = ModLimits::default();
    for (key, value, line) in limits {
        if two_words(value).is_none() {
            set_mod_limit(&mut defaults, key, value, *line)?;
        }
    }
    for module in &mut config.mods {
        module.limits = defaults.clone();
    }
    // ...and one that starts with a name overrides it for that mod
    for (key, value, line) in limits {
        if let Some((name, value)) = two_words(value) {
            let index = index_of(&config.mods, name, *line)?;
            set_mod_limit(&mut config.mods[index].limits, key, value, *line)?;
        }
    }

    for (value, line) in allows {
        let (name, list) = two_words(value).ok_or_else(|| {
            format!("invalid mod_allow on line {line}: expected \"<name> <capability>[,...]\"")
        })?;
        let index = index_of(&config.mods, name, *line)?;
        let names: Vec<String> = list
            .split(',')
            .map(|word| trim(word).to_owned())
            .filter(|word| !word.is_empty())
            .collect();
        let caps =
            Caps::parse(&names).map_err(|error| format!("mod_allow on line {line}: {error}"))?;
        let granted = &mut config.mods[index].caps;
        granted.log |= caps.log;
        granted.static_files |= caps.static_files;
        granted.ws |= caps.ws;
        granted.kv |= caps.kv;
    }

    for (value, line) in routes {
        let (prefix, name) = two_words(value)
            .filter(|(prefix, _)| prefix.starts_with('/'))
            .ok_or_else(|| {
                format!("invalid mod_route on line {line}: expected \"</prefix> <name>\"")
            })?;
        let module = index_of(&config.mods, name, *line)?;
        let taken = config.mod_routes.iter().any(|route| route.prefix == prefix)
            || config
                .proxy_routes
                .iter()
                .any(|route| route.prefix == prefix);
        if taken {
            return Err(format!(
                "the prefix {prefix} on line {line} already has a route"
            ));
        }
        if config.mod_routes.len() >= MAX_MOD_ROUTES {
            return Err(format!(
                "more than {MAX_MOD_ROUTES} mod_route lines (line {line})"
            ));
        }
        config.mod_routes.push(ModRoute {
            prefix: prefix.into(),
            module,
        });
    }
    for (value, line) in ws_routes {
        let (prefix, name) = two_words(value)
            .filter(|(prefix, _)| prefix.starts_with('/'))
            .ok_or_else(|| {
                format!("invalid ws_route on line {line}: expected \"</prefix> <name>\"")
            })?;
        let module = index_of(&config.mods, name, *line)?;
        if config.ws_routes.iter().any(|route| route.prefix == prefix) {
            return Err(format!(
                "the prefix {prefix} on line {line} already has a ws_route"
            ));
        }
        if !config.mods[module].caps.ws {
            return Err(format!(
                "ws_route on line {line}: grant the mod WebSocket with \"mod_allow = {name} ws\""
            ));
        }
        if config.ws_routes.len() >= MAX_MOD_ROUTES {
            return Err(format!(
                "more than {MAX_MOD_ROUTES} ws_route lines (line {line})"
            ));
        }
        config.ws_routes.push(ModRoute {
            prefix: prefix.into(),
            module,
        });
    }
    for module in &config.mods {
        let limits = &module.limits;
        // One body of the largest size must fit, or the mod could answer nobody
        if limits.buffer_limit < limits.max_body.max(limits.max_response) {
            return Err(format!(
                "mod_buffer_limit of mod '{}' is smaller than its mod_max_body or mod_max_response",
                module.name
            ));
        }
    }
    for (index, module) in config.mods.iter().enumerate() {
        let routed = |routes: &[ModRoute]| routes.iter().any(|route| route.module == index);
        if !routed(&config.mod_routes) && !routed(&config.ws_routes) {
            eprintln!(
                "Warning: mod '{}' has no mod_route or ws_route and gets no requests",
                module.name
            );
        }
    }
    Ok(())
}

fn set_mod_limit(
    limits: &mut ModLimits,
    key: &str,
    value: &str,
    line: usize,
) -> Result<(), String> {
    let fail = |expected: &str| Err(format!("{key} on line {line} must be {expected}"));
    let number = |min: u64, max: u64| {
        value
            .parse::<u64>()
            .ok()
            .filter(|n| (min..=max).contains(n))
    };
    match key {
        "mod_memory_limit" => match parse_size(value).filter(|n| (65536..=4 << 30).contains(n)) {
            Some(bytes) => limits.memory_limit = bytes,
            None => return fail("a size between 64K and 4G, such as 16M"),
        },
        "mod_max_body" => match parse_size(value).filter(|&n| n <= 1 << 30) {
            Some(bytes) => limits.max_body = bytes,
            None => return fail("a size of at most 1G, such as 1M"),
        },
        "mod_max_response" => match parse_size(value).filter(|&n| n <= 1 << 30) {
            Some(bytes) => limits.max_response = bytes,
            None => return fail("a size of at most 1G, such as 1M"),
        },
        "mod_buffer_limit" => match parse_size(value).filter(|n| (65536..=64 << 30).contains(n)) {
            Some(bytes) => limits.buffer_limit = bytes,
            None => return fail("a size between 64K and 64G, such as 32M"),
        },
        "mod_kv_limit" => match parse_size(value).filter(|n| (4096..=1 << 30).contains(n)) {
            Some(bytes) => limits.kv_limit = bytes,
            None => return fail("a size between 4K and 1G, such as 1M"),
        },
        "mod_cpu_ms" => match number(1, 60_000) {
            Some(ms) => limits.cpu_ms = ms as u32,
            None => return fail("between 1 and 60000"),
        },
        "mod_instances" => match number(0, 1024) {
            Some(count) => limits.instances = count as u32,
            None => return fail("between 0 and 1024"),
        },
        "mod_max_requests" => match number(0, u64::MAX) {
            Some(count) => limits.max_requests = count,
            None => return fail("a number, 0 for no limit"),
        },
        "mod_leak_action" => match value.to_ascii_lowercase().as_str() {
            "warn" => limits.leak_action = LeakAction::Warn,
            "recycle" => limits.leak_action = LeakAction::Recycle,
            _ => return fail("warn or recycle"),
        },
        _ => {}
    }
    Ok(())
}

/// Splits "first rest" at the first run of spaces; None if there is no rest.
fn two_words(value: &str) -> Option<(&str, &str)> {
    let (first, rest) = value.split_once(is_space)?;
    let rest = trim(rest);
    (!first.is_empty() && !rest.is_empty()).then_some((first, rest))
}

fn valid_mod_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Reads a byte count with an optional K, M or G suffix (powers of 1024).
fn parse_size(text: &str) -> Option<u64> {
    let (digits, shift) = match text.as_bytes().last()?.to_ascii_uppercase() {
        b'K' => (&text[..text.len() - 1], 10),
        b'M' => (&text[..text.len() - 1], 20),
        b'G' => (&text[..text.len() - 1], 30),
        _ => (text, 0),
    };
    let number = digits.parse::<u64>().ok()?;
    number.checked_mul(1 << shift)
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
/// Also says whether the URL gave a port.
fn parse_proxy_pass(value: &str) -> Option<(ProxyRoute, bool)> {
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

    let route = ProxyRoute {
        prefix: prefix.into(),
        host: host.into(),
        port,
        path: path.into(),
        upstream: None,
    };
    Some((route, authority.contains(':')))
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
             sandbox = required\n\
             www_path = site\nmax_connections = 99\nssl_cert_path = c.pem\n\
             ssl_key_path = k.pem\nproxy_pass = /api/ http://backend:3000/v1/\n\
             proxy_timeout = 5\nproxy_max_body = 12\n\
             trusted_proxy = 10.0.0.1 ::ffff:10.0.0.2\ntrusted_proxy = fd00::1 10.0.0.1\n");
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
            sandbox: Sandbox::Required,
            www_path: "site".into(),
            max_connections: 99,
            ssl_cert_path: "c.pem".into(),
            ssl_key_path: "k.pem".into(),
            proxy_routes: vec![ProxyRoute {
                prefix: "/api/".into(),
                host: "backend".into(),
                port: 3000,
                path: "/v1/".into(),
                upstream: None,
            }],
            proxy_timeout: 5,
            proxy_max_body: 12,
            upstreams: Vec::new(),
            // Written once each, an IPv4 address in IPv6 clothing as IPv4
            trusted_proxies: ["10.0.0.1", "10.0.0.2", "fd00::1"]
                .map(|address| address.parse().unwrap())
                .to_vec(),
            mods: Vec::new(),
            mod_routes: Vec::new(),
            ws_routes: Vec::new(),
        };
        assert_eq!(config, expected);
    }

    #[test]
    fn upstreams() {
        let config = ok(
            "proxy_pass = /api http://app/v1\nproxy_pass = /one http://other:81\n\
             upstream_check = /health\nupstream_policy = web least_connections\n\
             upstream = app 10.0.0.1:3000 10.0.0.2\nupstream = web w1 w2:8080\n\
             upstream = app 10.0.0.3:3001\nupstream_check = web off\n\
             proxy_pass = /web http://web\n",
        );
        let server = |host: &str, port| (host.to_owned(), port);
        assert_eq!(
            config.upstreams,
            [
                Upstream {
                    name: "app".into(),
                    servers: vec![
                        server("10.0.0.1", 3000),
                        server("10.0.0.2", 80),
                        server("10.0.0.3", 3001)
                    ],
                    balance: Balance::RoundRobin,
                    check: Some("/health".into()),
                },
                Upstream {
                    name: "web".into(),
                    servers: vec![server("w1", 80), server("w2", 8080)],
                    balance: Balance::LeastConnections,
                    check: None,
                },
            ]
        );
        let groups: Vec<_> = config.proxy_routes.iter().map(|r| r.upstream).collect();
        assert_eq!(groups, [Some(0), None, Some(1)]);
        assert_eq!(ok("upstream = app a\n").proxy_routes, []);

        for (text, part) in [
            ("upstream = app\n", "names no backend"),
            (
                "upstream = app a\nproxy_pass = / http://app:81\n",
                "takes no port",
            ),
            ("upstream = App a\n", "invalid upstream"),
            ("upstream = app a:0\n", "invalid backend"),
            ("upstream = app a:b\n", "invalid backend"),
            ("upstream = app http://a\n", "invalid backend"),
            ("trusted_proxy = 10.0.0.0/8\n", "is not an IP address"),
            (
                "trusted_proxy = 10.0.0.1 balancer.internal\n",
                "is not an IP address",
            ),
            ("trusted_proxy = 10.0.0.1:8080\n", "is not an IP address"),
            ("trusted_proxy = 0.0.0.0\n", "not the address of a machine"),
            ("trusted_proxy = ::\n", "not the address of a machine"),
            (
                "upstream_policy = app random\nupstream = app a\n",
                "upstream_policy",
            ),
            (
                "upstream_policy = fastest\nupstream = app a\n",
                "upstream_policy",
            ),
            (
                "upstream_check = app health\nupstream = app a\n",
                "upstream_check",
            ),
            (
                "upstream_check = web /health\nupstream = app a\n",
                "names the upstream 'web'",
            ),
        ] {
            assert!(err(text).contains(part), "{text:?}: {}", err(text));
        }
        let many = |n: usize| {
            let servers: Vec<String> = (0..n).map(|i| format!("h{i}")).collect();
            format!("upstream = app {}\n", servers.join(" "))
        };
        assert_eq!(
            ok(&many(MAX_UPSTREAM_SERVERS)).upstreams[0].servers.len(),
            16
        );
        assert!(err(&many(MAX_UPSTREAM_SERVERS + 1)).contains("more than 16 backends"));
        let groups: String = (0..=MAX_UPSTREAMS)
            .map(|i| format!("upstream = g{i} a\n"))
            .collect();
        assert!(err(&groups).contains("more than 16 upstreams"));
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

    #[test]
    fn mods_are_put_together_from_lines_in_any_order() {
        let config = ok("mod_route = /hello/ hello\n\
             mod_allow = hello log, static\n\
             mod_memory_limit = hello 32M\n\
             mod_cpu_ms = 20\n\
             mod = hello mods/hello.wasm\n\
             mod = other mods/other.wasm\n\
             mod_route = /other other\n\
             mod_route = /api/v2 hello\n\
             mod_leak_action = other warn\n\
             mod_max_body = 64K\n\
             mod_instances = 4\n\
             mod_max_requests = other 0\n");
        assert_eq!(config.mods.len(), 2);
        let hello = &config.mods[0];
        assert_eq!(
            (hello.name.as_str(), hello.path.as_str()),
            ("hello", "mods/hello.wasm")
        );
        assert!(hello.caps.log && hello.caps.static_files);
        assert_eq!(hello.limits.memory_limit, 32 << 20);
        assert_eq!(hello.limits.cpu_ms, 20);
        assert_eq!(hello.limits.leak_action, LeakAction::Recycle);
        assert_eq!(hello.limits.max_requests, 10_000);
        let other = &config.mods[1];
        assert_eq!(other.caps, Caps::default());
        assert_eq!(other.limits.memory_limit, 16 << 20);
        assert_eq!(other.limits.cpu_ms, 20);
        assert_eq!(other.limits.instances, 4);
        assert_eq!(other.limits.max_body, 65536);
        assert_eq!(other.limits.max_requests, 0);
        assert_eq!(other.limits.leak_action, LeakAction::Warn);
        let routes: Vec<(&str, usize)> = config
            .mod_routes
            .iter()
            .map(|r| (r.prefix.as_str(), r.module))
            .collect();
        assert_eq!(routes, vec![("/hello/", 0), ("/other", 1), ("/api/v2", 0)]);
    }

    #[test]
    fn mod_mistakes_are_fatal() {
        assert!(err("mod = hello\n").contains("invalid mod on line 1"));
        assert!(err("mod = Hello a.wasm\n").contains("invalid mod name"));
        assert!(err("mod = a a.wasm\nmod = a b.wasm\n").contains("defined twice"));
        assert!(err("mod_route = /x nobody\n").contains("which no mod line defines"));
        assert!(err("mod = a a.wasm\nmod_route = x a\n").contains("invalid mod_route"));
        assert!(
            err("mod = a a.wasm\nmod_route = /x a\nmod_route = /x a\n")
                .contains("already has a route")
        );
        assert!(
            err("mod = a a.wasm\nproxy_pass = /x http://127.0.0.1:1\nmod_route = /x a\n")
                .contains("already has a route")
        );
        assert!(
            err("mod = a a.wasm\nmod_allow = a network\n").contains("unknown capability 'network'")
        );
        assert!(err("mod_allow = b log\n").contains("which no mod line defines"));
        assert!(err("mod_memory_limit = 1K\n").contains("between 64K and 4G"));
        assert!(err("mod_memory_limit = b 16M\n").contains("which no mod line defines"));
        assert!(err("mod_cpu_ms = 0\n").contains("between 1 and 60000"));
        assert!(err("mod_leak_action = panic\n").contains("warn or recycle"));
        assert!(err("sandbox = of\n").contains("must be on, off or required"));
        assert_eq!(ok("sandbox = OFF\n").sandbox, Sandbox::Off);
        assert_eq!(ok("sandbox = off\nsandbox = yes\n").sandbox, Sandbox::On);
        assert!(err("mod_max_body = 2G\n").contains("at most 1G"));
        assert!(err("mod_max_response = 2G\n").contains("at most 1G"));
        assert!(
            err("mod = a a.wasm\nws_route = /ws a\n").contains("mod_allow = a ws"),
            "a ws_route needs the ws capability"
        );
        assert!(
            err("mod = a a.wasm\nmod_allow = a ws\nws_route = ws a\n").contains("invalid ws_route")
        );
        assert!(
            err("mod = a a.wasm\nmod_allow = a ws\nws_route = / a\nws_route = / a\n")
                .contains("already has a ws_route")
        );
        // The same prefix may carry requests and WebSocket connections
        let both = ok("mod = a a.wasm\nmod_allow = a ws\nmod_route = /a a\nws_route = /a a\n");
        assert_eq!(both.ws_routes, both.mod_routes);
        assert!(both.mods[0].caps.ws);
        assert!(err("mod_buffer_limit = 1K\n").contains("between 64K and 64G"));
        assert!(err("mod_kv_limit = 1K\n").contains("between 4K and 1G"));
        assert!(err("mod_kv_limit = 2G\n").contains("between 4K and 1G"));
        let kv = ok(
            "mod = a a.wasm\nmod = b b.wasm\nmod_route = /a a\nmod_route = /b b\n\
                     mod_allow = a kv,log\nmod_kv_limit = a 8M\n",
        );
        assert!(kv.mods[0].caps.kv && kv.mods[0].caps.log && !kv.mods[1].caps.kv);
        assert_eq!(kv.mods[0].limits.kv_limit, 8 << 20);
        assert_eq!(kv.mods[1].limits.kv_limit, 1 << 20);
        assert!(
            err("mod = a a.wasm\nmod_route = /a a\nmod_max_body = 64M\n")
                .contains("mod_buffer_limit of mod 'a' is smaller")
        );
        let config = ok(
            "mod = a a.wasm\nmod_route = /a a\nmod_max_response = a 2M\n\
                         mod_buffer_limit = 8M\n",
        );
        assert_eq!(config.mods[0].limits.max_response, 2 << 20);
        assert_eq!(config.mods[0].limits.buffer_limit, 8 << 20);
        let many: String = (0..=MAX_MODS)
            .map(|i| format!("mod = m{i} m.wasm\n"))
            .collect();
        assert!(err(&many).contains("more than 32 mod lines"));
    }

    #[test]
    fn sizes() {
        assert_eq!(parse_size("0"), Some(0));
        assert_eq!(parse_size("1500"), Some(1500));
        assert_eq!(parse_size("64k"), Some(65536));
        assert_eq!(parse_size("16M"), Some(16 << 20));
        assert_eq!(parse_size("2G"), Some(2 << 30));
        assert_eq!(parse_size(""), None);
        assert_eq!(parse_size("M"), None);
        assert_eq!(parse_size("-1M"), None);
        assert_eq!(parse_size("99999999999999999999G"), None);
        assert_eq!(parse_size("18446744073709551615G"), None);
    }
}
