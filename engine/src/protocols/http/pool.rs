use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::protocols::proxy::ProxyScheme;

/// Key used to partition idle keep-alive connections.
/// Incorporates `session_id` so private browsing sessions do not share pooled sockets,
/// and `proxy` so direct and proxied connections (or distinct proxies) never collide.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PoolKey {
    pub session_id: u64,
    pub host: String,
    pub port: u16,
    pub is_tls: bool,
    pub proxy: Option<(ProxyScheme, String, u16)>,
}

impl PoolKey {
    pub fn new(session_id: u64, host: &str, port: u16, is_tls: bool) -> Self {
        Self::with_proxy(session_id, host, port, is_tls, None)
    }

    pub fn with_proxy(
        session_id: u64,
        host: &str,
        port: u16,
        is_tls: bool,
        proxy: Option<(ProxyScheme, String, u16)>,
    ) -> Self {
        Self {
            session_id,
            host: host.to_ascii_lowercase(),
            port,
            is_tls,
            proxy: proxy.map(|(scheme, phost, pport)| (scheme, phost.to_ascii_lowercase(), pport)),
        }
    }
}

/// Metadata and state for an idle pooled connection.
pub struct PooledSocket<T> {
    pub socket: T,
    pub inserted_at: Instant,
    pub is_h2: bool,
}

/// Default global maximum number of idle connections across all pool keys.
pub const DEFAULT_MAX_IDLE_TOTAL: usize = 256;

/// A unified, memory-efficient connection pool supporting partition isolation.
pub struct ConnectionPool<T> {
    idle: HashMap<PoolKey, Vec<PooledSocket<T>>>,
    max_idle_per_key: usize,
    max_idle_total: usize,
    idle_timeout: Duration,
}

impl<T> ConnectionPool<T> {
    pub fn new(max_idle_per_key: usize, idle_timeout: Duration) -> Self {
        Self::with_max_idle_total(max_idle_per_key, DEFAULT_MAX_IDLE_TOTAL, idle_timeout)
    }

    pub fn with_max_idle_total(
        max_idle_per_key: usize,
        max_idle_total: usize,
        idle_timeout: Duration,
    ) -> Self {
        Self {
            idle: HashMap::new(),
            max_idle_per_key,
            max_idle_total,
            idle_timeout,
        }
    }

    /// Store an idle connection back into the pool for reuse.
    pub fn put(&mut self, key: PoolKey, socket: T, is_h2: bool) {
        if self.max_idle_per_key == 0 || self.max_idle_total == 0 {
            return;
        }
        if self.idle.get(&key).map_or(0, Vec::len) >= self.max_idle_per_key {
            return;
        }
        if self.total_idle() >= self.max_idle_total {
            self.evict_expired();
        }
        while self.total_idle() >= self.max_idle_total {
            if !self.evict_oldest() {
                return;
            }
        }
        let list = self.idle.entry(key).or_default();
        list.push(PooledSocket {
            socket,
            inserted_at: Instant::now(),
            is_h2,
        });
    }

    fn evict_oldest(&mut self) -> bool {
        let mut oldest: Option<(PoolKey, usize, Instant)> = None;
        for (k, list) in &self.idle {
            for (idx, sock) in list.iter().enumerate() {
                if oldest
                    .as_ref()
                    .map_or(true, |(_, _, ts)| sock.inserted_at < *ts)
                {
                    oldest = Some((k.clone(), idx, sock.inserted_at));
                }
            }
        }
        if let Some((key, idx, _)) = oldest {
            let remove_key = if let Some(list) = self.idle.get_mut(&key) {
                list.remove(idx);
                list.is_empty()
            } else {
                false
            };
            if remove_key {
                self.idle.remove(&key);
            }
            true
        } else {
            false
        }
    }

    /// Retrieve an available idle connection for the given key, evicting expired sockets.
    pub fn get(&mut self, key: &PoolKey) -> Option<PooledSocket<T>> {
        let now = Instant::now();
        if let Some(list) = self.idle.get_mut(key) {
            while let Some(pooled) = list.pop() {
                if now.duration_since(pooled.inserted_at) <= self.idle_timeout {
                    return Some(pooled);
                }
            }
        }
        None
    }

    /// Remove all expired connections across all sessions and hosts.
    pub fn evict_expired(&mut self) -> usize {
        let now = Instant::now();
        let timeout = self.idle_timeout;
        let mut evicted = 0;

        self.idle.retain(|_, list| {
            let before = list.len();
            list.retain(|c| now.duration_since(c.inserted_at) <= timeout);
            evicted += before - list.len();
            !list.is_empty()
        });

        evicted
    }

    /// Total number of idle connections across the entire pool.
    pub fn total_idle(&self) -> usize {
        self.idle.values().map(|v| v.len()).sum()
    }

    /// Clear all pooled connections for a specific session (e.g. on private session close).
    pub fn clear_session(&mut self, session_id: u64) {
        self.idle.retain(|k, _| k.session_id != session_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pool_put_and_get() {
        let mut pool = ConnectionPool::new(6, Duration::from_secs(60));
        let key = PoolKey::new(0, "example.com", 443, true);

        pool.put(key.clone(), 42, false);
        assert_eq!(pool.total_idle(), 1);

        let retrieved = pool.get(&key).expect("socket should be available");
        assert_eq!(retrieved.socket, 42);
        assert!(!retrieved.is_h2);
        assert_eq!(pool.total_idle(), 0);
    }

    #[test]
    fn test_pool_session_partition_isolation() {
        let mut pool = ConnectionPool::new(6, Duration::from_secs(60));
        let key_normal = PoolKey::new(0, "bank.com", 443, true);
        let key_private = PoolKey::new(1, "bank.com", 443, true);

        // Store socket in session 0
        pool.put(key_normal.clone(), 100, false);

        // Session 1 (private browsing) MUST NOT receive session 0's socket
        assert!(pool.get(&key_private).is_none());

        // Session 0 gets its socket
        let s0 = pool.get(&key_normal).expect("session 0 gets its socket");
        assert_eq!(s0.socket, 100);
    }

    #[test]
    fn test_pool_max_idle_limit() {
        let mut pool = ConnectionPool::new(2, Duration::from_secs(60));
        let key = PoolKey::new(0, "api.example.com", 80, false);

        pool.put(key.clone(), 1, false);
        pool.put(key.clone(), 2, false);
        pool.put(key.clone(), 3, false); // Exceeds limit 2

        assert_eq!(pool.total_idle(), 2);
    }

    #[test]
    fn test_pool_expiration_and_eviction() {
        let mut pool = ConnectionPool::new(6, Duration::from_millis(50));
        let key = PoolKey::new(0, "slow.com", 443, true);

        pool.put(key.clone(), 99, false);
        std::thread::sleep(Duration::from_millis(60));

        // Get should see it expired and return None
        assert!(pool.get(&key).is_none());
        assert_eq!(pool.total_idle(), 0);
    }

    #[test]
    fn test_pool_clear_session() {
        let mut pool = ConnectionPool::new(6, Duration::from_secs(60));
        let key1 = PoolKey::new(42, "example.com", 443, true);
        let key2 = PoolKey::new(42, "other.com", 443, true);
        let key_other_session = PoolKey::new(99, "example.com", 443, true);

        pool.put(key1, 1, false);
        pool.put(key2, 2, false);
        pool.put(key_other_session, 3, false);

        assert_eq!(pool.total_idle(), 3);
        pool.clear_session(42);
        assert_eq!(pool.total_idle(), 1);
    }

    #[test]
    fn test_pool_key_partitions_by_resolved_proxy() {
        let mut pool = ConnectionPool::new(6, Duration::from_secs(60));
        let direct = PoolKey::with_proxy(0, "example.com", 443, true, None);
        let http_proxy_a = PoolKey::with_proxy(
            0,
            "example.com",
            443,
            true,
            Some((ProxyScheme::Http, "Proxy-A.Local".to_string(), 8080)),
        );
        let http_proxy_a_lower = PoolKey::with_proxy(
            0,
            "example.com",
            443,
            true,
            Some((ProxyScheme::Http, "proxy-a.local".to_string(), 8080)),
        );
        let http_proxy_b = PoolKey::with_proxy(
            0,
            "example.com",
            443,
            true,
            Some((ProxyScheme::Http, "proxy-b.local".to_string(), 8080)),
        );
        let socks5_proxy_a = PoolKey::with_proxy(
            0,
            "example.com",
            443,
            true,
            Some((ProxyScheme::Socks5, "proxy-a.local".to_string(), 8080)),
        );

        pool.put(direct.clone(), 1, false);
        pool.put(http_proxy_a.clone(), 2, false);

        assert!(pool.get(&http_proxy_b).is_none());
        assert!(pool.get(&socks5_proxy_a).is_none());
        assert_eq!(pool.get(&http_proxy_a_lower).expect("proxy host case-insensitive").socket, 2);
        assert_eq!(pool.get(&direct).expect("direct socket isolated").socket, 1);
    }

    #[test]
    fn test_pool_global_max_idle_total_evicts_oldest() {
        let mut pool = ConnectionPool::with_max_idle_total(4, 2, Duration::from_secs(60));
        let k1 = PoolKey::new(0, "a.example.com", 443, true);
        let k2 = PoolKey::new(0, "b.example.com", 443, true);
        let k3 = PoolKey::new(0, "c.example.com", 443, true);

        pool.put(k1.clone(), 1, false);
        std::thread::sleep(Duration::from_millis(5));
        pool.put(k2.clone(), 2, false);
        std::thread::sleep(Duration::from_millis(5));
        pool.put(k3.clone(), 3, false);

        assert_eq!(pool.total_idle(), 2);
        assert!(pool.get(&k1).is_none(), "oldest idle socket should be evicted");
        assert_eq!(pool.get(&k2).unwrap().socket, 2);
        assert_eq!(pool.get(&k3).unwrap().socket, 3);
    }
}
