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

    /// The route of a list that covers the path. The static service reads
    /// "//site/x" and "/%73ite/x" as "/site/x", so the path counts both as it
    /// was sent and as the static service reads it, and the longest prefix
    /// over both wins: a mod routed over /site/private (to check a login)
    /// gets every request that would reach those files, however it is spelled
    /// and whatever other route covers the spelling.
    fn longest<'a>(
        routes: &'a [ModRoute],
        path: &str,
        clean: Option<&str>,
    ) -> Option<&'a ModRoute> {
        routes
            .iter()
            .filter(|route| {
                covers(&route.prefix, path)
                    || clean.is_some_and(|clean| covers(&route.prefix, clean))
            })
            .max_by_key(|route| route.prefix.len())
    }

    /// The mod that gets a WebSocket connection opened on this path, if a
    /// `ws_route` covers it. The longest prefix wins.
    pub fn resolve_ws(&self, path: &str) -> Option<usize> {
        if self.ws_routes.is_empty() {
            return None;
        }
        let clean = sanitize_url(path);
        Self::longest(&self.ws_routes, path, clean.as_deref()).map(|route| route.module)
    }

    /// The route with the longest prefix wins, whatever kind it is. Two
    /// routes cannot have the same prefix (the config refuses that).
    ///
    /// A proxy route keeps to the path as it was sent, because that is what
    /// the backend gets. A mod route also covers the other spellings of its
    /// paths (see `longest`), and wins over a proxy route that is not longer:
    /// with `proxy_pass = /` and a mod on /admin, "/%61dmin/x" goes to the mod.
    pub fn resolve(&self, path: &str) -> Target {
        let proxy = proxy::match_route(&self.proxy_routes, path);
        let module = if self.mod_routes.is_empty() {
            None
        } else {
            let clean = sanitize_url(path);
            Self::longest(&self.mod_routes, path, clean.as_deref())
        };
        match (proxy, module) {
            (Some(index), Some(route))
                if self.proxy_routes[index].prefix.len() > route.prefix.len() =>
            {
                Target::Proxy(index)
            }
            (_, Some(route)) => Target::Mod(route.module),
            (Some(index), None) => Target::Proxy(index),
            (None, None) => Target::Static,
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

    fn routes(proxy: &[&str], mods: &[&str], ws: &[&str]) -> RouteTable {
        let list = |prefixes: &[&str]| {
            prefixes
                .iter()
                .enumerate()
                .map(|(module, prefix)| ModRoute {
                    prefix: (*prefix).into(),
                    module,
                })
                .collect()
        };
        RouteTable {
            proxy_routes: proxy
                .iter()
                .map(|prefix| ProxyRoute {
                    prefix: (*prefix).into(),
                    host: "127.0.0.1".into(),
                    port: 1,
                    path: String::new(),
                    upstream: None,
                })
                .collect(),
            mod_routes: list(mods),
            ws_routes: list(ws),
        }
    }

    /// Another spelling of a path must not hand it to a shorter route.
    #[test]
    fn a_nested_mod_route_cannot_be_passed_by_another_spelling() {
        // Mod 0 covers everything (and may decline, which serves the file);
        // mod 1 guards /private.
        let table = routes(&[], &["/", "/private"], &[]);
        for path in [
            "/private",
            "/private/x",
            "//private/x",
            "/%70rivate/x",
            "/%50rivate/../private/x",
            "/./private/x",
            "///private//x",
            "/private%2fx",
            "/pr%69vate/",
        ] {
            let expected = match sanitize_url(path) {
                Some(clean) if covers("/private", &clean) => Target::Mod(1),
                _ => Target::Mod(0),
            };
            assert_eq!(table.resolve(path), expected, "{path}");
        }
        assert_eq!(table.resolve("//private/x"), Target::Mod(1));
        assert_eq!(table.resolve("/%70rivate/x"), Target::Mod(1));
        assert_eq!(table.resolve("/privately"), Target::Mod(0));
        assert_eq!(table.resolve("/%70rivately"), Target::Mod(0));

        // The same below a route that is not the root
        let table = routes(&[], &["/site", "/site/private"], &[]);
        assert_eq!(table.resolve("/site/private/x"), Target::Mod(1));
        assert_eq!(table.resolve("/site//private/x"), Target::Mod(1));
        assert_eq!(table.resolve("/site/%70rivate/x"), Target::Mod(1));
        assert_eq!(table.resolve("//site/private/x"), Target::Mod(1));
        assert_eq!(table.resolve("/site/public/x"), Target::Mod(0));
        assert_eq!(table.resolve("/site//public/x"), Target::Mod(0));
    }

    #[test]
    fn a_mod_route_below_a_proxy_route_gets_every_spelling() {
        let table = routes(&["/"], &["/admin"], &[]);
        assert_eq!(table.resolve("/x"), Target::Proxy(0));
        assert_eq!(table.resolve("/admin/x"), Target::Mod(0));
        assert_eq!(table.resolve("/%61dmin/x"), Target::Mod(0));
        assert_eq!(table.resolve("//admin/x"), Target::Mod(0));
        assert_eq!(table.resolve("/administrator"), Target::Proxy(0));
        assert_eq!(table.resolve("/%61dministrator"), Target::Proxy(0));

        let table = routes(&["/app"], &["/app/admin"], &[]);
        assert_eq!(table.resolve("/app/users"), Target::Proxy(0));
        assert_eq!(table.resolve("/app//admin/x"), Target::Mod(0));
        assert_eq!(table.resolve("/app/%61dmin"), Target::Mod(0));

        // A proxy route below a mod route keeps what is sent as written
        let table = routes(&["/site/api"], &["/site"], &[]);
        assert_eq!(table.resolve("/site/api/x"), Target::Proxy(0));
        assert_eq!(table.resolve("/site//api/x"), Target::Mod(0));
        assert_eq!(table.resolve("/site/%61pi/x"), Target::Mod(0));
    }

    #[test]
    fn a_nested_ws_route_cannot_be_passed_by_another_spelling() {
        let table = routes(&[], &[], &["/ws", "/ws/admin"]);
        assert_eq!(table.resolve_ws("/ws/chat"), Some(0));
        assert_eq!(table.resolve_ws("/ws/admin"), Some(1));
        assert_eq!(table.resolve_ws("/ws//admin"), Some(1));
        assert_eq!(table.resolve_ws("/ws/%61dmin/x"), Some(1));
        assert_eq!(table.resolve_ws("//ws/admin"), Some(1));
        assert_eq!(table.resolve_ws("/other"), None);
        assert_eq!(routes(&[], &[], &[]).resolve_ws("/ws"), None);
    }
}
