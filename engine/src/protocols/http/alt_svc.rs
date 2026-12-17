//! HTTP Alternative Services (Alt-Svc) registry per RFC 7838.
//!
//! Tracks advertised alternative endpoints (such as `h3=":443"`) with TTL expiration
//! and provides seamless discovery for HTTP/3 upgrades.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// A parsed Alt-Svc alternative endpoint entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AltSvcEntry {
    pub alpn: String,       // e.g. "h3", "h3-29"
    pub host: String,       // Alternative host (or origin host if omitted)
    pub port: u16,          // Alternative port
    pub expires_at: Instant,
    pub persist: bool,
}

/// Per-origin broken-state tracking for Happy Eyeballs v3 demotion.
#[derive(Debug, Clone, Copy)]
struct BrokenOriginState {
    failure_count: u32,
    broken_until: Instant,
}

/// Registry storing Alt-Svc records indexed by origin `host:port`.
pub struct AltSvcRegistry {
    entries: Mutex<HashMap<String, Vec<AltSvcEntry>>>,
    broken_origins: Mutex<HashMap<String, BrokenOriginState>>,
    /// Optional on-disk persistence file (TSV). When set, unexpired entries
    /// are saved on every mutation and loaded on `set_persist_path`, so
    /// Alt-Svc HTTP/3 upgrades survive browser restarts (bounded by `ma`).
    persist_path: Mutex<Option<PathBuf>>,
}

impl Default for AltSvcRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl AltSvcRegistry {
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            broken_origins: Mutex::new(HashMap::new()),
            persist_path: Mutex::new(None),
        }
    }

    /// Default persistence file for the current profile, if one is configured
    /// via `ZAWRA_PROFILE_DIR` (or the legacy `ZAWRA_PROFILE` wrapper var).
    pub fn default_persist_path() -> Option<PathBuf> {
        let dir = std::env::var_os("ZAWRA_PROFILE_DIR")
            .or_else(|| std::env::var_os("ZAWRA_PROFILE"))?;
        if dir.is_empty() {
            return None;
        }
        Some(PathBuf::from(dir).join("alt-svc.tsv"))
    }

    /// Enable on-disk persistence at `path` and load any saved entries.
    pub fn set_persist_path(&self, path: PathBuf) {
        if let Ok(mut slot) = self.persist_path.lock() {
            *slot = Some(path);
        }
        self.load_persisted();
    }

    fn load_persisted(&self) {
        let path = match self.persist_path.lock() {
            Ok(slot) => slot.clone(),
            Err(_) => None,
        };
        let Some(path) = path else {
            return;
        };
        let Ok(content) = std::fs::read_to_string(&path) else {
            return;
        };
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let now = Instant::now();
        let mut loaded: HashMap<String, Vec<AltSvcEntry>> = HashMap::new();
        for line in content.lines() {
            let f: Vec<&str> = line.split('\t').collect();
            if f.len() < 6 {
                continue;
            }
            let Ok(port) = f[3].parse::<u16>() else { continue };
            let Ok(expires_unix) = f[4].parse::<u64>() else { continue };
            if expires_unix <= now_unix {
                continue;
            }
            loaded.entry(f[0].to_string()).or_default().push(AltSvcEntry {
                alpn: f[1].to_string(),
                host: f[2].to_string(),
                port,
                expires_at: now + Duration::from_secs(expires_unix - now_unix),
                persist: f[5] == "1",
            });
        }
        if let Ok(mut lock) = self.entries.lock() {
            for (key, mut list) in loaded {
                let slot = lock.entry(key).or_default();
                for entry in list.drain(..) {
                    if let Some(existing) = slot.iter_mut().find(|e| e.alpn == entry.alpn) {
                        *existing = entry;
                    } else {
                        slot.push(entry);
                    }
                }
            }
        }
    }

    fn save_persisted(&self) {
        let path = match self.persist_path.lock() {
            Ok(slot) => slot.clone(),
            Err(_) => None,
        };
        let Some(path) = path else {
            return;
        };
        let now = Instant::now();
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut out = String::new();
        if let Ok(lock) = self.entries.lock() {
            for (key, list) in lock.iter() {
                for e in list {
                    if e.expires_at <= now {
                        continue;
                    }
                    let remaining = e.expires_at.duration_since(now).as_secs();
                    out.push_str(&format!(
                        "{}\t{}\t{}\t{}\t{}\t{}\n",
                        key,
                        e.alpn,
                        e.host,
                        e.port,
                        now_unix + remaining,
                        if e.persist { 1 } else { 0 }
                    ));
                }
            }
        }
        // Write-then-rename so a crash mid-write cannot corrupt the file.
        let tmp = path.with_extension("tsv.tmp");
        if std::fs::write(&tmp, out).is_ok() {
            let _ = std::fs::rename(&tmp, &path);
        }
    }

    /// Clear all cached alternative services and broken-origin demotions.
    pub fn clear(&self) {
        if let Ok(mut lock) = self.entries.lock() {
            lock.clear();
        }
        if let Ok(mut lock) = self.broken_origins.lock() {
            lock.clear();
        }
    }

    /// Mark an origin (`host:port`) as broken for HTTP/3 with exponential backoff
    /// (60s -> 120s -> 300s).
    pub fn mark_broken(&self, origin_host: &str, origin_port: u16) {
        let key = format!("{}:{}", origin_host.to_ascii_lowercase(), origin_port);
        if let Ok(mut lock) = self.broken_origins.lock() {
            let state = lock.entry(key).or_insert_with(|| BrokenOriginState {
                failure_count: 0,
                broken_until: Instant::now(),
            });
            state.failure_count = state.failure_count.saturating_add(1);
            let backoff_secs = match state.failure_count {
                1 => 60,
                2 => 120,
                _ => 300,
            };
            state.broken_until = Instant::now() + Duration::from_secs(backoff_secs);
        }
    }

    /// Reset broken-origin state for (`host:port`) on HTTP/3 success.
    pub fn mark_healthy(&self, origin_host: &str, origin_port: u16) {
        let key = format!("{}:{}", origin_host.to_ascii_lowercase(), origin_port);
        if let Ok(mut lock) = self.broken_origins.lock() {
            lock.remove(&key);
        }
    }

    /// Insert or update Alt-Svc directives parsed from an `Alt-Svc` response header.
    ///
    /// Supports RFC 7838 format:
    /// - `clear`: clears all alternative services for this origin.
    /// - `h3=":443"; ma=86400; persist=1`
    /// - Comma-separated alternatives: `h3=":443"; ma=86400, h3-29=":443"; ma=3600`
    pub fn insert(&self, origin_host: &str, origin_port: u16, header_val: &str) {
        let key = format!("{}:{}", origin_host.to_ascii_lowercase(), origin_port);
        let header_val = header_val.trim();

        if header_val.eq_ignore_ascii_case("clear") {
            if let Ok(mut lock) = self.entries.lock() {
                lock.remove(&key);
            }
            self.save_persisted();
            return;
        }

        let parsed_entries = Self::parse_header(origin_host, origin_port, header_val);
        if parsed_entries.is_empty() {
            return;
        }

        if let Ok(mut lock) = self.entries.lock() {
            let list = lock.entry(key).or_insert_with(Vec::new);
            for new_entry in parsed_entries {
                // If an entry for the same ALPN already exists, update it, otherwise append.
                if let Some(existing) = list.iter_mut().find(|e| e.alpn == new_entry.alpn) {
                    *existing = new_entry;
                } else {
                    list.push(new_entry);
                }
            }
        }
        self.save_persisted();
    }

    /// Parse one or more comma-separated Alt-Svc directives.
    pub fn parse_header(origin_host: &str, origin_port: u16, header_val: &str) -> Vec<AltSvcEntry> {
        let mut results = Vec::new();
        let now = Instant::now();

        for directive in header_val.split(',') {
            let part = directive.trim();
            if part.is_empty() || part.eq_ignore_ascii_case("clear") {
                continue;
            }

            // Syntax: <protocol-id>="<alt-authority>" [; <param-name>=<param-value>]*
            let eq_idx = match part.find('=') {
                Some(idx) => idx,
                None => continue,
            };

            let alpn = part[..eq_idx].trim().to_string();
            let remainder = part[eq_idx + 1..].trim();

            let (alt_authority, params_str) = if remainder.starts_with('"') {
                if let Some(close_quote) = remainder[1..].find('"') {
                    (&remainder[1..1 + close_quote], remainder[1 + close_quote + 1..].trim())
                } else {
                    (remainder.trim_matches('"'), "")
                }
            } else {
                let semi = remainder.find(';').unwrap_or(remainder.len());
                (remainder[..semi].trim(), remainder[semi..].trim())
            };

            // Parse alternative host & port
            let (target_host, target_port) = if alt_authority.starts_with(':') {
                let p: u16 = match alt_authority[1..].parse() {
                    Ok(p) => p,
                    Err(_) => origin_port,
                };
                (origin_host.to_string(), p)
            } else if let Some(colon) = alt_authority.rfind(':') {
                let h = alt_authority[..colon].to_string();
                let p: u16 = match alt_authority[colon + 1..].parse() {
                    Ok(p) => p,
                    Err(_) => origin_port,
                };
                (h, p)
            } else {
                (origin_host.to_string(), origin_port)
            };

            // Parse parameters: ma=<seconds>, persist=1
            let mut max_age_secs: u64 = 86400; // default 24h per RFC 7838
            let mut persist = false;

            for param in params_str.split(';') {
                let p = param.trim();
                if let Some(rest) = p.strip_prefix("ma=") {
                    if let Ok(secs) = rest.trim().parse::<u64>() {
                        max_age_secs = secs;
                    }
                } else if let Some(rest) = p.strip_prefix("persist=") {
                    if rest.trim() == "1" {
                        persist = true;
                    }
                }
            }

            let expires_at = now + Duration::from_secs(max_age_secs);

            results.push(AltSvcEntry {
                alpn,
                host: target_host,
                port: target_port,
                expires_at,
                persist,
            });
        }

        results
    }

    /// Retrieve the highest-priority HTTP/3 alternative service target if available,
    /// unexpired, and not currently demoted as broken.
    pub fn get_h3_target(&self, origin_host: &str, origin_port: u16) -> Option<(String, u16)> {
        let key = format!("{}:{}", origin_host.to_ascii_lowercase(), origin_port);
        let now = Instant::now();

        if let Ok(broken_lock) = self.broken_origins.lock() {
            if let Some(state) = broken_lock.get(&key) {
                if now < state.broken_until {
                    return None;
                }
            }
        }

        let mut lock = self.entries.lock().ok()?;
        let list = lock.get_mut(&key)?;

        // Prune expired entries
        list.retain(|e| e.expires_at > now);

        // Find "h3" or "h3-29"
        for entry in list.iter() {
            if entry.alpn == "h3" || entry.alpn == "h3-29" {
                return Some((entry.host.clone(), entry.port));
            }
        }

        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_persist_roundtrip_across_registry_instances() {
        let path = std::env::temp_dir().join(format!("zawra-altsvc-test-{}.tsv", std::process::id()));
        let _ = std::fs::remove_file(&path);

        let first = AltSvcRegistry::new();
        first.set_persist_path(path.clone());
        first.insert("example.com", 443, "h3=\":8443\"; ma=3600");
        assert_eq!(first.get_h3_target("example.com", 443), Some(("example.com".to_string(), 8443)));
        assert!(path.exists(), "persist file should be written on insert");

        // A fresh registry (browser restart) loads the saved entry.
        let second = AltSvcRegistry::new();
        second.set_persist_path(path.clone());
        assert_eq!(second.get_h3_target("example.com", 443), Some(("example.com".to_string(), 8443)));

        // `clear` removes the persisted entry too.
        second.insert("example.com", 443, "clear");
        let third = AltSvcRegistry::new();
        third.set_persist_path(path.clone());
        assert_eq!(third.get_h3_target("example.com", 443), None);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    #[test]
    fn test_parse_simple_h3_alt_svc() {
        let entries = AltSvcRegistry::parse_header("example.com", 443, "h3=\":443\"; ma=86400");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].alpn, "h3");
        assert_eq!(entries[0].host, "example.com");
        assert_eq!(entries[0].port, 443);
        assert!(!entries[0].persist);
    }

    #[test]
    fn test_parse_multiple_alt_svc_with_persist() {
        let header = "h3=\":443\"; ma=86400; persist=1, h3-29=\":443\"; ma=3600";
        let entries = AltSvcRegistry::parse_header("example.com", 443, header);
        assert_eq!(entries.len(), 2);

        assert_eq!(entries[0].alpn, "h3");
        assert_eq!(entries[0].port, 443);
        assert!(entries[0].persist);

        assert_eq!(entries[1].alpn, "h3-29");
        assert_eq!(entries[1].port, 443);
        assert!(!entries[1].persist);
    }

    #[test]
    fn test_parse_alt_svc_custom_host_and_port() {
        let header = "h3=\"alt.cloudflare.com:8443\"; ma=300";
        let entries = AltSvcRegistry::parse_header("example.com", 443, header);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].alpn, "h3");
        assert_eq!(entries[0].host, "alt.cloudflare.com");
        assert_eq!(entries[0].port, 8443);
    }

    #[test]
    fn test_registry_insert_and_lookup() {
        let registry = AltSvcRegistry::new();
        assert_eq!(registry.get_h3_target("youtube.com", 443), None);

        registry.insert("youtube.com", 443, "h3=\":443\"; ma=86400");
        assert_eq!(registry.get_h3_target("youtube.com", 443), Some(("youtube.com".to_string(), 443)));

        // Clear
        registry.insert("youtube.com", 443, "clear");
        assert_eq!(registry.get_h3_target("youtube.com", 443), None);
    }

    #[test]
    fn test_registry_expiration() {
        let registry = AltSvcRegistry::new();
        registry.insert("fast.com", 443, "h3=\":443\"; ma=0");
        std::thread::sleep(Duration::from_millis(10));
        assert_eq!(registry.get_h3_target("fast.com", 443), None);
    }

    #[test]
    fn test_broken_origin_demotion_and_exponential_backoff() {
        let registry = AltSvcRegistry::new();
        registry.insert("quic.example.com", 443, "h3=\":443\"; ma=86400");
        assert_eq!(
            registry.get_h3_target("quic.example.com", 443),
            Some(("quic.example.com".to_string(), 443))
        );

        // 1st failure -> 60s backoff
        registry.mark_broken("quic.example.com", 443);
        assert_eq!(registry.get_h3_target("quic.example.com", 443), None);
        {
            let lock = registry.broken_origins.lock().unwrap();
            let state = lock.get("quic.example.com:443").unwrap();
            assert_eq!(state.failure_count, 1);
            let rem = state.broken_until.saturating_duration_since(Instant::now());
            assert!(rem >= Duration::from_secs(55) && rem <= Duration::from_secs(60));
        }

        // Re-inserting Alt-Svc header must NOT clear broken demotion
        registry.insert("quic.example.com", 443, "h3=\":443\"; ma=86400");
        assert_eq!(registry.get_h3_target("quic.example.com", 443), None);

        // 2nd failure -> 120s backoff
        registry.mark_broken("quic.example.com", 443);
        {
            let lock = registry.broken_origins.lock().unwrap();
            let state = lock.get("quic.example.com:443").unwrap();
            assert_eq!(state.failure_count, 2);
            let rem = state.broken_until.saturating_duration_since(Instant::now());
            assert!(rem >= Duration::from_secs(115) && rem <= Duration::from_secs(120));
        }

        // 3rd failure -> 300s backoff
        registry.mark_broken("quic.example.com", 443);
        {
            let lock = registry.broken_origins.lock().unwrap();
            let state = lock.get("quic.example.com:443").unwrap();
            assert_eq!(state.failure_count, 3);
            let rem = state.broken_until.saturating_duration_since(Instant::now());
            assert!(rem >= Duration::from_secs(295) && rem <= Duration::from_secs(300));
        }

        // 4th failure -> capped at 300s backoff
        registry.mark_broken("quic.example.com", 443);
        {
            let lock = registry.broken_origins.lock().unwrap();
            let state = lock.get("quic.example.com:443").unwrap();
            assert_eq!(state.failure_count, 4);
            let rem = state.broken_until.saturating_duration_since(Instant::now());
            assert!(rem >= Duration::from_secs(295) && rem <= Duration::from_secs(300));
        }
    }

    #[test]
    fn test_broken_origin_recovery_and_backoff_expiry() {
        let registry = AltSvcRegistry::new();
        registry.insert("recover.example.com", 443, "h3=\":443\"; ma=86400");

        // Demote once (60s)
        registry.mark_broken("recover.example.com", 443);
        assert_eq!(registry.get_h3_target("recover.example.com", 443), None);

        // Simulate backoff window elapsing without mark_healthy
        {
            let mut lock = registry.broken_origins.lock().unwrap();
            let state = lock.get_mut("recover.example.com:443").unwrap();
            state.broken_until = Instant::now() - Duration::from_secs(1);
        }
        assert_eq!(
            registry.get_h3_target("recover.example.com", 443),
            Some(("recover.example.com".to_string(), 443))
        );

        // Failing again after expiry advances backoff to 120s (failure_count == 2)
        registry.mark_broken("recover.example.com", 443);
        assert_eq!(registry.get_h3_target("recover.example.com", 443), None);
        {
            let lock = registry.broken_origins.lock().unwrap();
            assert_eq!(lock.get("recover.example.com:443").unwrap().failure_count, 2);
        }

        // mark_healthy resets failure_count and restores target immediately
        registry.mark_healthy("recover.example.com", 443);
        assert_eq!(
            registry.get_h3_target("recover.example.com", 443),
            Some(("recover.example.com".to_string(), 443))
        );
        assert!(!registry
            .broken_origins
            .lock()
            .unwrap()
            .contains_key("recover.example.com:443"));
    }
}
