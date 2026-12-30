//! The route table: which service answers a request path.

use crate::config::{Config, ModRoute, ProxyRoute};
use crate::services::proxy;
use crate::services::static_files::sanitize_url;

/// What serves a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// A file below the web root.
    Static,
    /// The backend of the proxy route with this index.
    Proxy(usize),
    /// The mod with this index.
    Mod(usize),
}

pub struct RouteTable {
    proxy_routes: Vec<ProxyRoute>,
    mod_routes: Vec<ModRoute>,
    ws_routes: Vec<ModRoute>,
}

/// Whether a route prefix covers a path: "/api" covers "/api" and "/api/x",
/// but not "/apiary".
pub fn covers(prefix: &str, path: &str) -> bool {
    match path.strip_prefix(prefix) {
        Some(rest) => prefix.ends_with('/') || rest.is_empty() || rest.starts_with('/'),
        None => false,
    }
}

impl RouteTable {
    pub fn new(config: &Config) -> Self {
        RouteTable {
            proxy_routes: config.proxy_routes.clone(),
            mod_routes: config.mod_routes.clone(),
            ws_routes: config.ws_routes.clone(),
        }
    }

    fn mod_route(&self, path: &str) -> Option<&ModRoute> {
        self.mod_routes
            .iter()
            .filter(|route| covers(&route.prefix, path))
            .max_by_key(|route| route.prefix.len())
    }

    /// The mod that gets a WebSocket connection opened on this path, if a
    /// `ws_route` covers it. The longest prefix wins.
    pub fn resolve_ws(&self, path: &str) -> Option<usize> {
        let find = |path: &str| {
            self.ws_routes
                .iter()
                .filter(|route| covers(&route.prefix, path))
                .max_by_key(|route| route.prefix.len())
                .map(|route| route.module)
        };
        if self.ws_routes.is_empty() {
            return None;
        }
        find(path).or_else(|| sanitize_url(path).and_then(|clean| find(&clean)))
    }

    /// The route with the longest prefix wins, whatever kind it is. Two
    /// routes cannot have the same prefix (the config refuses that).
    pub fn resolve(&self, path: &str) -> Target {
        let proxy = proxy::match_route(&self.proxy_routes, path);
        let proxy_len = proxy.map_or(0, |index| self.proxy_routes[index].prefix.len());
        match (proxy, self.mod_route(path)) {
            (_, Some(route)) if route.prefix.len() > proxy_len => return Target::Mod(route.module),
            (Some(index), _) => return Target::Proxy(index),
            _ => {}
        }
        if self.mod_routes.is_empty() {
            return Target::Static;
        }
        // The static service reads "//site/x" and "/%73ite/x" as "/site/x".
        // A mod routed over /site (to check a login, to add headers) must get
        // every request that would reach those files, however it is spelled.
        match sanitize_url(path).and_then(|clean| self.mod_route(&clean).map(|r| r.module)) {
            Some(module) => Target::Mod(module),
            None => Target::Static,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_longest_prefix_wins_across_kinds() {
        let mut config = Config::default();
        let proxy = |prefix: &str| ProxyRoute {
            prefix: prefix.into(),
            host: "127.0.0.1".into(),
            port: 1,
            path: String::new(),
            upstream: None,
        };
        let module = |prefix: &str, module| ModRoute {
            prefix: prefix.into(),
            module,
        };
        config.proxy_routes = vec![proxy("/api"), proxy("/app/v2/")];
        config.mod_routes = vec![module("/api/hello", 0), module("/app/", 1), module("/m", 2)];
        let table = RouteTable::new(&config);

        assert_eq!(table.resolve("/"), Target::Static);
        assert_eq!(table.resolve("/index.html"), Target::Static);
        assert_eq!(table.resolve("/api"), Target::Proxy(0));
        assert_eq!(table.resolve("/api/users"), Target::Proxy(0));
        assert_eq!(table.resolve("/apiary"), Target::Static);
        assert_eq!(table.resolve("/api/hello"), Target::Mod(0));
        assert_eq!(table.resolve("/api/hello/x"), Target::Mod(0));
        assert_eq!(table.resolve("/api/hellos"), Target::Proxy(0));
        assert_eq!(table.resolve("/app/x"), Target::Mod(1));
        assert_eq!(table.resolve("/app/v2/x"), Target::Proxy(1));
        assert_eq!(table.resolve("/m"), Target::Mod(2));
        assert_eq!(table.resolve("/m/x"), Target::Mod(2));
        assert_eq!(table.resolve("/mx"), Target::Static);

        // Other spellings of a path under a mod route reach the mod as well
        assert_eq!(table.resolve("//m/secret.html"), Target::Mod(2));
        assert_eq!(table.resolve("/%6d/secret.html"), Target::Mod(2));
        assert_eq!(table.resolve("///app//x"), Target::Mod(1));
        assert_eq!(table.resolve("/%6dx"), Target::Static);
        // The proxy keeps to the prefix as written, like the C server
        assert_eq!(table.resolve("//api/users"), Target::Static);
    }
}
