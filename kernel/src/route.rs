//! The route table: which service answers a request path.

use crate::config::Config;

/// What serves a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// A file below the web root.
    Static,
}

pub struct RouteTable {}

impl RouteTable {
    pub fn new(_config: &Config) -> Self {
        RouteTable {}
    }

    pub fn resolve(&self, _path: &str) -> Target {
        Target::Static
    }
}
