//! The route table: which service answers a request path.

use crate::config::{Config, ProxyRoute};
use crate::services::proxy;

/// What serves a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// A file below the web root.
    Static,
    /// The backend of the proxy route with this index.
    Proxy(usize),
}

pub struct RouteTable {
    proxy_routes: Vec<ProxyRoute>,
}

impl RouteTable {
    pub fn new(config: &Config) -> Self {
        RouteTable {
            proxy_routes: config.proxy_routes.clone(),
        }
    }

    pub fn resolve(&self, path: &str) -> Target {
        match proxy::match_route(&self.proxy_routes, path) {
            Some(route) => Target::Proxy(route),
            None => Target::Static,
        }
    }
}
