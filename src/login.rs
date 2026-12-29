//! Slows down password guessing: after too many failed logins from an
//! address, logins from it are refused for a while, right or wrong.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const MAX_FAILURES: u32 = 5;
pub const PAUSE: Duration = Duration::from_secs(60);
const MAX_ADDRESSES: usize = 10_000;

#[derive(Clone, Copy)]
struct Failures {
    count: u32,
    last: Instant,
}

#[derive(Debug, PartialEq)]
pub enum Outcome {
    Accepted,
    Refused,
    /// This failure was the last one allowed: the pause starts.
    Paused,
    /// Not even looked at. The time is what is left of the pause.
    Blocked(Duration),
}

#[derive(Default)]
pub struct Limiter(Mutex<HashMap<IpAddr, Failures>>);

/// One IPv6 network counts as one address: its holder can use all of it.
fn key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) & !u128::from(u64::MAX)).into()),
        v4 => v4,
    }
}

impl Limiter {
    /// Runs `check` unless the address is paused. The lock is held throughout,
    /// so guesses sent at the same time are counted one by one.
    ///
    /// A success does not clear the count: an open page logs in every few
    /// seconds, and would clear it for others behind the same address.
    pub fn attempt(&self, ip: IpAddr, now: Instant, check: impl FnOnce() -> bool) -> Outcome {
        let ip = key(ip);
        let mut all = self.0.lock().unwrap();
        let mut count = 0;
        if let Some(f) = all.get(&ip) {
            let since = now.saturating_duration_since(f.last);
            if since < PAUSE {
                if f.count >= MAX_FAILURES {
                    return Outcome::Blocked(PAUSE - since);
                }
                count = f.count;
            }
        }
        if check() {
            return Outcome::Accepted;
        }
        if all.len() >= MAX_ADDRESSES && !all.contains_key(&ip) {
            all.retain(|_, f| now.saturating_duration_since(f.last) < PAUSE);
            if all.len() >= MAX_ADDRESSES {
                if let Some(oldest) = all.iter().min_by_key(|(_, f)| f.last).map(|(ip, _)| *ip) {
                    all.remove(&oldest);
                }
            }
        }
        count += 1;
        all.insert(ip, Failures { count, last: now });
        if count == MAX_FAILURES { Outcome::Paused } else { Outcome::Refused }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pauses_one_address_after_five_failures() {
        let l = Limiter::default();
        let (a, b) = ("10.0.0.7".parse().unwrap(), "10.0.0.8".parse().unwrap());
        let t = Instant::now();
        for _ in 0..4 {
            assert_eq!(l.attempt(a, t, || false), Outcome::Refused);
        }
        assert_eq!(l.attempt(a, t, || true), Outcome::Accepted, "a success does not clear the count");
        assert_eq!(l.attempt(a, t, || false), Outcome::Paused);
        assert_eq!(l.attempt(a, t, || panic!("checked during the pause")), Outcome::Blocked(PAUSE));
        assert_eq!(l.attempt(b, t, || true), Outcome::Accepted, "other addresses are not affected");
        let later = t + PAUSE;
        assert_eq!(l.attempt(a, later, || false), Outcome::Refused);
        assert_eq!(l.attempt(a, later, || true), Outcome::Accepted);
    }

    #[test]
    fn an_ipv6_network_counts_as_one() {
        assert_eq!(key("2001:db8::1".parse().unwrap()), key("2001:db8::ffff:1".parse().unwrap()));
        assert_ne!(key("2001:db8::1".parse().unwrap()), key("2001:db8:0:1::1".parse().unwrap()));
        assert_eq!(key("::ffff:10.0.0.7".parse().unwrap()), key("10.0.0.7".parse().unwrap()));
    }
}
