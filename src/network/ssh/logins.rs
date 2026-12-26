use crate::network::limiter::per_source_key;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::Mutex;

const MAX_REMEMBERED: usize = 4096;

type Hashed = [u8; 32];

/// What `accept_after` has to remember between connections.
///
/// Most bots try one password per connection, so a count kept per connection
/// never reaches the threshold. And a password that has worked once has to keep
/// working, also from another address: scanners hand their finds to a separate
/// loader. Credentials are kept as hashes, so entries have a fixed size
/// whatever the client sends.
#[derive(Default)]
pub(super) struct LoginMemory(Mutex<Remembered>);

#[derive(Default)]
struct Remembered {
    failures: HashMap<IpAddr, u32>,
    working_logins: HashMap<Hashed, ()>,
    solved_accounts: HashMap<Hashed, ()>,
}

impl LoginMemory {
    pub(super) fn accepts(&self, ip: IpAddr, user: &str, password: &str, after: u32) -> bool {
        let source = per_source_key(ip);
        let login = hashed(user, password);
        let account = hashed(&source.to_string(), user);
        let mut seen = self.0.lock().unwrap_or_else(|e| e.into_inner());

        if seen.working_logins.contains_key(&login) {
            return true;
        }
        // This source already knows the account's password; it has only one.
        if seen.solved_accounts.contains_key(&account) {
            return false;
        }
        let attempts = seen.failures.get(&source).copied().unwrap_or(0) + 1;
        if attempts < after {
            insert_bounded(&mut seen.failures, source, attempts);
            return false;
        }
        seen.failures.remove(&source);
        insert_bounded(&mut seen.working_logins, login, ());
        insert_bounded(&mut seen.solved_accounts, account, ());
        true
    }
}

// ponytail: evicts an arbitrary entry, upgrade to oldest-first when sensors see
// more than `MAX_REMEMBERED` sources between two daily resets.
fn insert_bounded<K: Copy + Eq + Hash, V>(map: &mut HashMap<K, V>, key: K, value: V) {
    if map.len() >= MAX_REMEMBERED && !map.contains_key(&key) {
        if let Some(evicted) = map.keys().next().copied() {
            map.remove(&evicted);
        }
    }
    map.insert(key, value);
}

fn hashed(first: &str, second: &str) -> Hashed {
    let mut hasher = Sha256::new();
    hasher.update((first.len() as u64).to_be_bytes());
    hasher.update(first.as_bytes());
    hasher.update(second.as_bytes());
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([203, 0, 113, n])
    }

    #[test]
    fn attempts_add_up_across_connections_and_the_find_keeps_working() {
        let logins = LoginMemory::default();
        assert!(!logins.accepts(ip(1), "root", "123456", 3));
        assert!(!logins.accepts(ip(1), "root", "admin", 3));
        assert!(logins.accepts(ip(1), "root", "toor", 3));

        assert!(
            logins.accepts(ip(1), "root", "toor", 3),
            "same source again"
        );
        assert!(
            logins.accepts(ip(2), "root", "toor", 3),
            "a separate loader"
        );
    }

    #[test]
    fn an_account_has_one_password_per_source() {
        let logins = LoginMemory::default();
        assert!(logins.accepts(ip(1), "root", "toor", 1));
        assert!(!logins.accepts(ip(1), "root", "other", 1));
        assert!(!logins.accepts(ip(1), "root", "other", 1));
        assert!(
            logins.accepts(ip(1), "admin", "admin", 1),
            "another account"
        );
    }

    #[test]
    fn sources_are_counted_separately() {
        let logins = LoginMemory::default();
        assert!(!logins.accepts(ip(1), "root", "a", 2));
        assert!(!logins.accepts(ip(2), "root", "b", 2));
        assert!(logins.accepts(ip(1), "root", "c", 2));
    }

    #[test]
    fn a_flood_of_sources_does_not_grow_the_memory() {
        let logins = LoginMemory::default();
        for n in 0..(MAX_REMEMBERED as u32 + 500) {
            let source = IpAddr::from(n.to_be_bytes());
            logins.accepts(source, "root", "x", 2);
            logins.accepts(source, &format!("user{n}"), "y", 1);
        }
        let seen = logins.0.lock().unwrap();
        assert!(seen.failures.len() <= MAX_REMEMBERED);
        assert!(seen.working_logins.len() <= MAX_REMEMBERED);
        assert!(seen.solved_accounts.len() <= MAX_REMEMBERED);
    }
}
