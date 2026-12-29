//! Per-client request rate limit (port of src/rate_limit.c).

use std::net::IpAddr;

/// Bounded table of request counters, one per client address.
pub struct RateLimiter {}

impl RateLimiter {
    pub fn new() -> Self {
        unimplemented!()
    }

    /// Counts one request from `ip`. Returns false when the client is over
    /// its limit and the request must be refused with 429.
    pub fn check(&self, _ip: IpAddr) -> bool {
        unimplemented!()
    }
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new()
    }
}
