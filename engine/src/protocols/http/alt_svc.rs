//! HTTP Alternative Services (Alt-Svc) registry per RFC 7838.
//!
//! Tracks advertised alternative endpoints (such as `h3=":443"`) with TTL expiration
//! and provides seamless discovery for HTTP/3 upgrades.

use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

/// Upper bound for `Alt-Svc` max-age (`ma=`) to prevent `Instant`/`SystemTime`
/// overflow panics on untrusted values such as `ma=18446744073709551615`.
const MAX_ALT_SVC_AGE_SECS: u64 = 30 * 24 * 3600; // 30 days

/// Maximum size of the on-disk persistence file (`alt-svc.tsv`) read on startup.
const MAX_PERSIST_FILE_BYTES: u64 = 4 * 1024 * 1024; // 4 MiB

/// Maximum distinct origin keys tracked in memory / on disk.
const MAX_TRACKED_ORIGINS: usize = 4096;

/// Maximum alternative entries tracked per origin.
const MAX_ENTRIES_PER_ORIGIN: usize = 8;

/// Process-wide sequence counter for collision-free atomic temp files.
static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Returns true iff `s` is a non-empty printable ASCII token with no whitespace
/// or control characters (`\t`, `\r`, `\n`, NUL, DEL, etc.), preventing TSV
/// delimiter / newline injection into `alt-svc.tsv`.
fn is_valid_tsv_token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b > 0x20 && b < 0x7f)
}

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
    /// are saved on every mutation (including across restarts regardless of
    /// RFC 7838 `persist=1`, matching browser behavior since `persist=1` only
    /// governs network-interface changes) and loaded on `set_persist_path`,
    /// bounded by `MAX_ALT_SVC_AGE_SECS`.
    persist_path: Mutex<Option<PathBuf>>,
    /// Serializes on-disk temp-file write + rename across concurrent callers.
    persist_write_lock: Mutex<()>,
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
            persist_write_lock: Mutex::new(()),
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

        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        opts.custom_flags(libc::O_NOFOLLOW);

        let Ok(file) = opts.open(&path) else {
            return;
        };
        let Ok(meta) = file.metadata() else {
            return;
        };
        if !meta.is_file() {
            return;
        }

        let mut content = String::new();
        if file
            .take(MAX_PERSIST_FILE_BYTES)
            .read_to_string(&mut content)
            .is_err()
        {
            return;
        }

        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let now = Instant::now();
        let mut loaded: HashMap<String, Vec<AltSvcEntry>> = HashMap::new();
        for line in content.lines() {
            let f: Vec<&str> = line.split('\t').collect();
            if f.len() != 6 {
                continue;
            }
            if !is_valid_tsv_token(f[0])
                || !is_valid_tsv_token(f[1])
                || !is_valid_tsv_token(f[2])
            {
                continue;
            }
            let Ok(port) = f[3].parse::<u16>() else { continue };
            if port == 0 {
                continue;
            }
            let Ok(expires_unix) = f[4].parse::<u64>() else { continue };
            if expires_unix <= now_unix {
                continue;
            }
            let remaining = (expires_unix - now_unix).min(MAX_ALT_SVC_AGE_SECS);
            let Some(expires_at) = now.checked_add(Duration::from_secs(remaining)) else {
                continue;
            };
            if !loaded.contains_key(f[0]) && loaded.len() >= MAX_TRACKED_ORIGINS {
                continue;
            }
            let list = loaded.entry(f[0].to_string()).or_default();
            if list.len() >= MAX_ENTRIES_PER_ORIGIN {
                continue;
            }
            list.push(AltSvcEntry {
                alpn: f[1].to_string(),
                host: f[2].to_string(),
                port,
                expires_at,
                persist: f[5] == "1",
            });
        }
        if let Ok(mut lock) = self.entries.lock() {
            for (key, mut list) in loaded {
                if !lock.contains_key(&key) && lock.len() >= MAX_TRACKED_ORIGINS {
                    break;
                }
                let slot = lock.entry(key).or_default();
                for entry in list.drain(..) {
                    if let Some(existing) = slot.iter_mut().find(|e| e.alpn == entry.alpn) {
                        *existing = entry;
                    } else if slot.len() < MAX_ENTRIES_PER_ORIGIN {
                        slot.push(entry);
                    }
                }
            }
        }
    }

    fn save_persisted(&self) {
        let _write_guard = match self.persist_write_lock.lock() {
            Ok(g) => g,
            Err(_) => return,
        };
        let path = match self.persist_path.lock() {
            Ok(slot) => slot.clone(),
            Err(_) => None,
        };
        let Some(path) = path else {
            return;
        };
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        let now = Instant::now();
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut out = String::new();
        if let Ok(lock) = self.entries.lock() {
            for (key, list) in lock.iter() {
                if !is_valid_tsv_token(key) {
                    continue;
                }
                for e in list {
                    if e.expires_at <= now
                        || e.port == 0
                        || !is_valid_tsv_token(&e.alpn)
                        || !is_valid_tsv_token(&e.host)
                    {
                        continue;
                    }
                    let remaining = e
                        .expires_at
                        .duration_since(now)
                        .as_secs()
                        .min(MAX_ALT_SVC_AGE_SECS);
                    out.push_str(&format!(
                        "{}\t{}\t{}\t{}\t{}\t{}\n",
                        key,
                        e.alpn,
                        e.host,
                        e.port,
                        now_unix.saturating_add(remaining),
                        if e.persist { 1 } else { 0 }
                    ));
                }
            }
        }
        // Write to a unique, private (0600), non-symlink temp file, sync, then rename
        // so crashes or concurrent writers cannot corrupt or leak the file.
        let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("alt-svc.tsv");
        let tmp_name = format!("{}.tmp.{}.{}", file_name, std::process::id(), seq);
        let tmp = path.with_file_name(tmp_name);

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);

        let write_ok = opts.open(&tmp).and_then(|mut f| {
            f.write_all(out.as_bytes())?;
            f.sync_all()
        });
        if write_ok.is_ok() {
            if std::fs::rename(&tmp, &path).is_err() {
                let _ = std::fs::remove_file(&tmp);
            }
        } else {
            let _ = std::fs::remove_file(&tmp);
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
        self.save_persisted();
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
        if !is_valid_tsv_token(origin_host) || origin_port == 0 {
            return;
        }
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

        let mut modified = false;
        if let Ok(mut lock) = self.entries.lock() {
            let now = Instant::now();
            if !lock.contains_key(&key) && lock.len() >= MAX_TRACKED_ORIGINS {
                // Evict expired origins before refusing a new one.
                lock.retain(|_, list| {
                    list.retain(|e| e.expires_at > now);
                    !list.is_empty()
                });
            }
            if lock.contains_key(&key) || lock.len() < MAX_TRACKED_ORIGINS {
                let list = lock.entry(key).or_insert_with(Vec::new);
                list.retain(|e| e.expires_at > now);
                for new_entry in parsed_entries {
                    // If an entry for the same ALPN already exists, update it, otherwise append up to cap.
                    if let Some(existing) = list.iter_mut().find(|e| e.alpn == new_entry.alpn) {
                        *existing = new_entry;
                        modified = true;
                    } else if list.len() < MAX_ENTRIES_PER_ORIGIN {
                        list.push(new_entry);
                        modified = true;
                    }
                }
            }
        }
        if modified {
            self.save_persisted();
        }
    }

    /// Parse one or more comma-separated Alt-Svc directives.
    pub fn parse_header(origin_host: &str, origin_port: u16, header_val: &str) -> Vec<AltSvcEntry> {
        let mut results = Vec::new();
        if !is_valid_tsv_token(origin_host) || origin_port == 0 {
            return results;
        }
        let now = Instant::now();

        for directive in header_val.split(',') {
            if results.len() >= MAX_ENTRIES_PER_ORIGIN {
                break;
            }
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
            if !is_valid_tsv_token(&alpn) {
                continue;
            }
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

            if !is_valid_tsv_token(&target_host) || target_port == 0 {
                continue;
            }

            // Parse parameters: ma=<seconds>, persist=1
            let mut max_age_secs: u64 = 86400; // default 24h per RFC 7838
            let mut persist = false;

            for param in params_str.split(';') {
                let p = param.trim();
                if let Some(rest) = p.strip_prefix("ma=") {
                    if let Ok(secs) = rest.trim().parse::<u64>() {
                        max_age_secs = secs.min(MAX_ALT_SVC_AGE_SECS);
                    }
                } else if let Some(rest) = p.strip_prefix("persist=") {
                    if rest.trim() == "1" {
                        persist = true;
                    }
                }
            }

            let Some(expires_at) = now.checked_add(Duration::from_secs(max_age_secs)) else {
                continue;
            };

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

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "persist file must be 0600");
        }

        // A fresh registry (browser restart) loads the saved entry.
        let second = AltSvcRegistry::new();
        second.set_persist_path(path.clone());
        assert_eq!(second.get_h3_target("example.com", 443), Some(("example.com".to_string(), 8443)));

        // `clear` removes the persisted entry too.
        second.insert("example.com", 443, "clear");
        let third = AltSvcRegistry::new();
        third.set_persist_path(path.clone());
        assert_eq!(third.get_h3_target("example.com", 443), None);

        // `AltSvcRegistry::clear()` also persists the clear to disk.
        third.insert("example.com", 443, "h3=\":8443\"; ma=3600");
        third.clear();
        let fourth = AltSvcRegistry::new();
        fourth.set_persist_path(path.clone());
        assert_eq!(fourth.get_h3_target("example.com", 443), None);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn test_parse_clamps_huge_max_age_without_panic() {
        let before = Instant::now();
        let entries = AltSvcRegistry::parse_header(
            "example.com",
            443,
            "h3=\":443\"; ma=18446744073709551615",
        );
        assert_eq!(entries.len(), 1);
        let rem = entries[0].expires_at.saturating_duration_since(before);
        assert!(
            rem <= Duration::from_secs(MAX_ALT_SVC_AGE_SECS + 5),
            "ma should be clamped to MAX_ALT_SVC_AGE_SECS"
        );
    }

    #[test]
    fn test_parse_rejects_tsv_injection_and_port_zero() {
        // Tab / newline / control characters in host or ALPN must be rejected.
        assert!(AltSvcRegistry::parse_header(
            "example.com",
            443,
            "h3=\"evil.com\tinjected:443\"; ma=3600"
        )
        .is_empty());
        assert!(AltSvcRegistry::parse_header(
            "example.com",
            443,
            "h3\tinj=\":443\"; ma=3600"
        )
        .is_empty());
        assert!(AltSvcRegistry::parse_header(
            "example.com",
            443,
            "h3=\"evil.com\nfake.com:443\th3\tbad\t443\t9999999999\t1:443\"; ma=3600"
        )
        .is_empty());
        assert!(AltSvcRegistry::parse_header("example.com", 443, "h3=\":0\"; ma=3600").is_empty());
        assert!(AltSvcRegistry::parse_header("bad\thost", 443, "h3=\":443\"; ma=3600").is_empty());
    }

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
