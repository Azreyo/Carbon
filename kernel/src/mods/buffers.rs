//! The buffer budget of one mod (`mod_buffer_limit`): how much kernel memory
//! may hold its request bodies and the response bodies its clients have not
//! taken yet. Neither is in the mod's own memory, so `mod_memory_limit` does
//! not see them, and without a budget a few hundred slow clients could fill
//! the server's memory through one mod.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::rate_limit::client_key;

/// The unit the budget is counted in, in bytes.
const UNIT: usize = 1024;
/// One client (`client_key`) may hold this part of the budget (but always one body
/// of the largest size), so a single slow client cannot take it all.
const CLIENT_SHARE: usize = 4;

pub struct Buffers {
    budget: Arc<Semaphore>,
    per_client: usize,
    /// Units held per client address.
    clients: Mutex<HashMap<IpAddr, usize>>,
}

/// The budget, or the client's share of it, is used up.
#[derive(Debug, PartialEq, Eq)]
pub struct NoRoom;

/// A part of the budget, given back when dropped.
pub struct Held {
    buffers: Arc<Buffers>,
    client: IpAddr,
    units: usize,
    permit: OwnedSemaphorePermit,
}

fn units(bytes: usize) -> usize {
    bytes.div_ceil(UNIT)
}

impl Buffers {
    /// A budget of `limit` bytes for a mod whose largest body has `largest`.
    pub fn new(limit: usize, largest: usize) -> Arc<Buffers> {
        let total = (limit / UNIT).min(Semaphore::MAX_PERMITS);
        Arc::new(Buffers {
            budget: Arc::new(Semaphore::new(total)),
            per_client: (total / CLIENT_SHARE).max(units(largest)),
            clients: Mutex::new(HashMap::new()),
        })
    }

    fn take(self: &Arc<Self>, client: IpAddr, units: usize) -> Option<OwnedSemaphorePermit> {
        let mut clients = self.clients.lock().unwrap_or_else(|e| e.into_inner());
        let held = clients.get(&client).copied().unwrap_or(0);
        if held + units > self.per_client {
            return None;
        }
        let permit = Arc::clone(&self.budget)
            .try_acquire_many_owned(u32::try_from(units).ok()?)
            .ok()?;
        clients.insert(client, held + units);
        Some(permit)
    }

    /// Takes `bytes` out of the budget for a client, or says there is no
    /// room. Nothing is held for an empty body.
    pub fn hold(self: &Arc<Self>, client: IpAddr, bytes: usize) -> Result<Option<Held>, NoRoom> {
        if bytes == 0 {
            return Ok(None);
        }
        let units = units(bytes);
        // The share is per client, not per address: see `client_key`
        let client = client_key(client);
        let permit = self.take(client, units).ok_or(NoRoom)?;
        Ok(Some(Held {
            buffers: Arc::clone(self),
            client,
            units,
            permit,
        }))
    }
}

impl Held {
    /// Takes `bytes` more for the same client.
    pub fn grow(&mut self, bytes: usize) -> Result<(), NoRoom> {
        let more = units(bytes);
        let permit = self.buffers.take(self.client, more).ok_or(NoRoom)?;
        self.permit.merge(permit);
        self.units += more;
        Ok(())
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        let mut clients = self
            .buffers
            .clients
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(held) = clients.get_mut(&self.client) {
            *held = held.saturating_sub(self.units);
            if *held == 0 {
                clients.remove(&self.client);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([10, 0, 0, last])
    }

    #[test]
    fn the_budget_is_shared_and_comes_back() {
        let buffers = Buffers::new(64 * UNIT, 16 * UNIT);
        assert!(buffers.hold(ip(1), 0).unwrap().is_none());
        let held: Vec<_> = (1..=4)
            .map(|n| buffers.hold(ip(n), 16 * UNIT).unwrap())
            .collect();
        // Full: not one byte more, for anyone
        assert!(buffers.hold(ip(9), 1).is_err());
        drop(held);
        assert!(buffers.hold(ip(9), 16 * UNIT).is_ok());
        assert!(buffers.clients.lock().unwrap().is_empty());
    }

    #[test]
    fn one_client_gets_a_quarter() {
        let buffers = Buffers::new(64 * UNIT, 4 * UNIT);
        let mut first = buffers.hold(ip(1), 10 * UNIT).unwrap().unwrap();
        assert!(first.grow(6 * UNIT).is_ok());
        assert!(first.grow(1).is_err());
        assert!(buffers.hold(ip(1), 1).is_err());
        // Others are not affected
        let other = buffers.hold(ip(2), 16 * UNIT).unwrap();
        drop(first);
        assert!(buffers.hold(ip(1), 16 * UNIT).is_ok());
        drop(other);
    }

    #[test]
    fn the_largest_body_always_fits_one_client() {
        // A budget of exactly one body: the quarter rule must not lock it out
        let buffers = Buffers::new(8 * UNIT, 8 * UNIT);
        let held = buffers.hold(ip(1), 8 * UNIT).unwrap();
        assert!(buffers.hold(ip(2), 1).is_err());
        drop(held);
        assert!(buffers.hold(ip(2), 8 * UNIT - 5).is_ok());
    }
}
