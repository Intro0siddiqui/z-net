//! Pure-Rust network-layer Ad & Tracker Blocker.
//!
//! Supports:
//! - Hosts-file rules (`0.0.0.0 ads.example.com`, `127.0.0.1 tracker.net`)
//! - EasyList domain-anchor rules (`||doubleclick.net^`, `||ads.example.com/banner.js`)
//! - Plain URL substring patterns
//! - Allowlist exception rules (`@@||good.example.com^`, `@@...`)
//! - Comments (`!`, `#`, `[Adblock ...]`)
//! - Basic filter options (`$third-party`, `$~third-party`, `$domain=a.com|~b.com`)
//!
//! Zero external crate dependencies; uses `std` only.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{OnceLock, RwLock};

/// Summary statistics returned by [`AdBlocker::load_rules`] and [`AdBlocker::stats`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AdBlockStats {
    pub total_rules: usize,
    pub blocked_domains: usize,
    pub allowed_domains: usize,
    pub block_patterns: usize,
    pub allow_patterns: usize,
    pub ignored_lines: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ThirdPartyMode {
    Any,
    OnlyThirdParty,
    OnlyFirstParty,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RuleOptions {
    third_party: ThirdPartyMode,
    include_domains: Vec<String>,
    exclude_domains: Vec<String>,
}

impl Default for RuleOptions {
    fn default() -> Self {
        Self {
            third_party: ThirdPartyMode::Any,
            include_domains: Vec::new(),
            exclude_domains: Vec::new(),
        }
    }
}

impl RuleOptions {
    fn is_unrestricted(&self) -> bool {
        self.third_party == ThirdPartyMode::Any
            && self.include_domains.is_empty()
            && self.exclude_domains.is_empty()
    }

    fn matches(&self, req_host: &str, page_host: Option<&str>) -> bool {
        match self.third_party {
            ThirdPartyMode::Any => {}
            ThirdPartyMode::OnlyThirdParty => match page_host {
                Some(ph) if is_third_party(req_host, ph) => {}
                _ => return false,
            },
            ThirdPartyMode::OnlyFirstParty => match page_host {
                Some(ph) if is_third_party(req_host, ph) => return false,
                _ => {}
            },
        }

        if !self.exclude_domains.is_empty() {
            if let Some(ph) = page_host {
                if self.exclude_domains.iter().any(|d| host_matches_domain(ph, d)) {
                    return false;
                }
            }
        }

        if !self.include_domains.is_empty() {
            match page_host {
                Some(ph) if self.include_domains.iter().any(|d| host_matches_domain(ph, d)) => {}
                _ => return false,
            }
        }

        true
    }
}

#[derive(Debug, Clone)]
struct PatternRule {
    /// If present, the request host must match this domain or a subdomain of it.
    domain_anchor: Option<String>,
    /// Lowercased path/URL substring that must appear in the lowercased URL (after host if `domain_anchor` is set).
    substring: Option<String>,
    options: RuleOptions,
}

impl PatternRule {
    fn matches(&self, url_lower: &str, req_host: &str, page_host: Option<&str>) -> bool {
        if !self.options.matches(req_host, page_host) {
            return false;
        }
        if let Some(ref domain) = self.domain_anchor {
            if !host_matches_domain(req_host, domain) {
                return false;
            }
        }
        if let Some(ref sub) = self.substring {
            if !url_lower.contains(sub.as_str()) {
                return false;
            }
        }
        true
    }
}

#[derive(Debug, Default)]
struct RuleStore {
    blocked_domains: HashSet<String>,
    allowed_domains: HashSet<String>,
    block_patterns: Vec<PatternRule>,
    allow_patterns: Vec<PatternRule>,
    ignored_lines: usize,
}

impl RuleStore {
    fn is_empty(&self) -> bool {
        self.blocked_domains.is_empty()
            && self.allowed_domains.is_empty()
            && self.block_patterns.is_empty()
            && self.allow_patterns.is_empty()
    }

    fn stats(&self) -> AdBlockStats {
        let blocked_domains = self.blocked_domains.len();
        let allowed_domains = self.allowed_domains.len();
        let block_patterns = self.block_patterns.len();
        let allow_patterns = self.allow_patterns.len();
        AdBlockStats {
            total_rules: blocked_domains + allowed_domains + block_patterns + allow_patterns,
            blocked_domains,
            allowed_domains,
            block_patterns,
            allow_patterns,
            ignored_lines: self.ignored_lines,
        }
    }

    fn clear(&mut self) {
        self.blocked_domains.clear();
        self.allowed_domains.clear();
        self.block_patterns.clear();
        self.allow_patterns.clear();
        self.ignored_lines = 0;
    }
}

/// Thread-safe network-layer Ad & Tracker Blocker.
pub struct AdBlocker {
    enabled: AtomicBool,
    rules: RwLock<RuleStore>,
}

impl Default for AdBlocker {
    fn default() -> Self {
        Self::new()
    }
}

impl AdBlocker {
    /// Create a new enabled `AdBlocker` with an empty rule set.
    pub fn new() -> Self {
        Self {
            enabled: AtomicBool::new(true),
            rules: RwLock::new(RuleStore::default()),
        }
    }

    /// Enable or disable blocking at runtime.
    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Relaxed);
    }

    /// Return whether blocking is currently enabled.
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    /// Parse and merge rules from a hosts-file or EasyList-formatted string.
    ///
    /// Returns updated rule counts after loading.
    pub fn load_rules(&self, rules: &str) -> AdBlockStats {
        let mut store = self.rules.write().unwrap_or_else(|e| e.into_inner());
        for raw_line in rules.lines() {
            if !parse_and_insert_line(raw_line, &mut store) {
                store.ignored_lines += 1;
            }
        }
        store.stats()
    }

    /// Remove all loaded block/allow rules.
    pub fn clear(&self) {
        let mut store = self.rules.write().unwrap_or_else(|e| e.into_inner());
        store.clear();
    }

    /// Return current rule statistics.
    pub fn stats(&self) -> AdBlockStats {
        let store = self.rules.read().unwrap_or_else(|e| e.into_inner());
        store.stats()
    }

    /// Decide whether a request to `url` initiated from `page_host` should be blocked.
    ///
    /// Allowlist (`@@`) rules always take precedence over block rules.
    pub fn should_block(&self, url: &str, page_host: Option<&str>) -> bool {
        if !self.enabled.load(Ordering::Relaxed) {
            return false;
        }
        if url.is_empty() {
            return false;
        }

        let store = self.rules.read().unwrap_or_else(|e| e.into_inner());
        if store.is_empty() {
            return false;
        }

        let req_host = extract_host(url).unwrap_or_default();
        let page_norm = page_host
            .map(normalize_host)
            .filter(|h| !h.is_empty());
        let page_ref = page_norm.as_deref();

        let url_lower = if !store.allow_patterns.is_empty() || !store.block_patterns.is_empty() {
            url.to_ascii_lowercase()
        } else {
            String::new()
        };

        // 1. Allowlist takes strict precedence over block rules.
        if !req_host.is_empty() && domain_set_matches(&store.allowed_domains, &req_host) {
            return false;
        }
        if !store.allow_patterns.is_empty()
            && store
                .allow_patterns
                .iter()
                .any(|p| p.matches(&url_lower, &req_host, page_ref))
        {
            return false;
        }

        // 2. O(labels) HashSet check for exact and parent-domain blocks.
        if !req_host.is_empty() && domain_set_matches(&store.blocked_domains, &req_host) {
            return true;
        }

        // 3. Pattern rules (substrings, domain+path anchors, and optioned rules).
        if !store.block_patterns.is_empty()
            && store
                .block_patterns
                .iter()
                .any(|p| p.matches(&url_lower, &req_host, page_ref))
        {
            return true;
        }

        false
    }
}

/// Process-wide global `AdBlocker` singleton used by the C ABI.
pub fn global() -> &'static AdBlocker {
    static INSTANCE: OnceLock<AdBlocker> = OnceLock::new();
    INSTANCE.get_or_init(AdBlocker::new)
}

// ============================================================
// Parsing helpers
// ============================================================

/// Parse a single rule line and insert it into `store`.
/// Returns `true` if a rule was accepted, `false` if empty/comment/malformed.
fn parse_and_insert_line(raw_line: &str, store: &mut RuleStore) -> bool {
    let line = raw_line.trim();
    if line.is_empty() {
        return false;
    }

    // Comments and EasyList metadata headers.
    if line.starts_with('!') || line.starts_with('#') || line.starts_with('[') {
        return false;
    }

    // Skip cosmetic/element-hiding rules (`##`, `#@#`, `#?#`).
    if line.contains("##") || line.contains("#@#") || line.contains("#?#") {
        return false;
    }

    // Hosts-file format: `0.0.0.0 ads.example.com` or `127.0.0.1 tracker.net # comment`
    match parse_hosts_line(line) {
        HostsLine::Blocked(host) => {
            store.blocked_domains.insert(host);
            return true;
        }
        HostsLine::Skipped => return false,
        HostsLine::NotHosts => {}
    }

    // EasyList exception prefix.
    let (is_allow, body) = if let Some(rest) = line.strip_prefix("@@") {
        (true, rest.trim())
    } else {
        (false, line)
    };
    if body.is_empty() || body.starts_with('$') {
        return false;
    }

    // Split optional `$options` suffix (avoid splitting `$` inside regex-like things if none present).
    let (pattern_raw, options) = match body.rfind('$') {
        Some(idx) if idx > 0 => {
            let opt_str = &body[idx + 1..];
            let opts = parse_options(opt_str);
            (&body[..idx], opts)
        }
        _ => (body, RuleOptions::default()),
    };

    let pattern = pattern_raw.trim();
    if pattern.is_empty() {
        return false;
    }

    // EasyList domain-anchor rule: `||domain.com^` or `||domain.com/path`
    if let Some(rest) = pattern.strip_prefix("||") {
        return insert_domain_anchor_rule(rest, is_allow, options, store);
    }

    // Plain URL substring rule (strip leading/trailing wildcard `*` and trailing `^` separator).
    let cleaned = pattern
        .trim_matches('*')
        .trim_end_matches('^')
        .to_ascii_lowercase();
    if cleaned.is_empty() {
        return false;
    }

    let rule = PatternRule {
        domain_anchor: None,
        substring: Some(cleaned),
        options,
    };
    if is_allow {
        store.allow_patterns.push(rule);
    } else {
        store.block_patterns.push(rule);
    }
    true
}

fn insert_domain_anchor_rule(
    rest: &str,
    is_allow: bool,
    options: RuleOptions,
    store: &mut RuleStore,
) -> bool {
    let trimmed = rest.trim_end_matches('^');
    if trimmed.is_empty() {
        return false;
    }

    // Split domain portion from optional path/query portion.
    let split_idx = trimmed.find(|c| c == '/' || c == '?' || c == '^');
    let (domain_part, path_part) = match split_idx {
        Some(idx) => (&trimmed[..idx], Some(&trimmed[idx..])),
        None => (trimmed, None),
    };

    let domain = normalize_host(domain_part);
    if !is_valid_domain(&domain) {
        return false;
    }

    // Fast path: pure domain rule with no path and no options -> O(1) HashSet.
    if path_part.is_none() && options.is_unrestricted() {
        if is_allow {
            store.allowed_domains.insert(domain);
        } else {
            store.blocked_domains.insert(domain);
        }
        return true;
    }

    // Build path substring if present.
    let substring = path_part.and_then(|p| {
        let s = p
            .trim_start_matches('^')
            .trim_end_matches('^')
            .trim_matches('*')
            .to_ascii_lowercase();
        if s.is_empty() || s == "/" {
            None
        } else {
            Some(s)
        }
    });

    let rule = PatternRule {
        domain_anchor: Some(domain),
        substring,
        options,
    };
    if is_allow {
        store.allow_patterns.push(rule);
    } else {
        store.block_patterns.push(rule);
    }
    true
}

enum HostsLine {
    Blocked(String),
    Skipped,
    NotHosts,
}

fn parse_hosts_line(line: &str) -> HostsLine {
    // Strip inline `#` comment.
    let no_comment = match line.split('#').next() {
        Some(s) => s.trim(),
        None => return HostsLine::NotHosts,
    };
    let mut parts = no_comment.split_whitespace();
    let Some(ip) = parts.next() else {
        return HostsLine::NotHosts;
    };
    if ip != "0.0.0.0" && ip != "127.0.0.1" && ip != "::1" && ip != "::" {
        return HostsLine::NotHosts;
    }
    let Some(host_raw) = parts.next() else {
        return HostsLine::Skipped;
    };
    // Reject extra unexpected tokens (e.g. `0.0.0.0 not a domain!`).
    if parts.next().is_some() {
        return HostsLine::Skipped;
    }
    let host = normalize_host(host_raw);
    if !is_valid_domain(&host) {
        return HostsLine::Skipped;
    }
    // Skip loopback/local boilerplate entries commonly found in hosts files.
    if matches!(
        host.as_str(),
        "localhost"
            | "localhost.localdomain"
            | "local"
            | "broadcasthost"
            | "ip6-localhost"
            | "ip6-loopback"
            | "0.0.0.0"
    ) {
        return HostsLine::Skipped;
    }
    HostsLine::Blocked(host)
}

fn parse_options(opt_str: &str) -> RuleOptions {
    let mut opts = RuleOptions::default();
    for raw in opt_str.split(',') {
        let opt = raw.trim().to_ascii_lowercase();
        if opt.is_empty() {
            continue;
        }
        if opt == "third-party" || opt == "3p" {
            opts.third_party = ThirdPartyMode::OnlyThirdParty;
        } else if opt == "~third-party" || opt == "first-party" || opt == "1p" {
            opts.third_party = ThirdPartyMode::OnlyFirstParty;
        } else if let Some(domain_list) = opt.strip_prefix("domain=") {
            for d_raw in domain_list.split('|') {
                let d_trim = d_raw.trim();
                if let Some(neg) = d_trim.strip_prefix('~') {
                    let norm = normalize_host(neg);
                    if is_valid_domain(&norm) {
                        opts.exclude_domains.push(norm);
                    }
                } else {
                    let norm = normalize_host(d_trim);
                    if is_valid_domain(&norm) {
                        opts.include_domains.push(norm);
                    }
                }
            }
        }
        // Unknown/resource-type options are ignored cleanly.
    }
    opts
}

// ============================================================
// Host & domain matching helpers
// ============================================================

fn extract_host(url: &str) -> Option<String> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return None;
    }

    let after_scheme = if let Some(idx) = trimmed.find("://") {
        &trimmed[idx + 3..]
    } else if let Some(rest) = trimmed.strip_prefix("//") {
        rest
    } else {
        trimmed
    };

    let authority_end = after_scheme
        .find(|c| c == '/' || c == '?' || c == '#')
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];

    // Strip optional userinfo (`user:pass@host`).
    let host_port = match authority.rfind('@') {
        Some(idx) => &authority[idx + 1..],
        None => authority,
    };

    // Strip optional `:port`, respecting bracketed IPv6 literals.
    let host_raw = if let Some(rest) = host_port.strip_prefix('[') {
        let end = rest.find(']')?;
        &rest[..end]
    } else {
        match host_port.rfind(':') {
            Some(idx) => &host_port[..idx],
            None => host_port,
        }
    };

    let host = normalize_host(host_raw);
    if host.is_empty() {
        None
    } else {
        Some(host)
    }
}

fn normalize_host(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn is_valid_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 {
        return false;
    }
    if domain.contains(' ') || domain.contains('/') || domain.contains('*') {
        return false;
    }
    domain
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
}

/// Check whether `host` or any of its parent domains is present in `set`.
fn domain_set_matches(set: &HashSet<String>, host: &str) -> bool {
    if set.is_empty() {
        return false;
    }
    let mut current = host;
    loop {
        if set.contains(current) {
            return true;
        }
        match current.find('.') {
            Some(idx) => current = &current[idx + 1..],
            None => return false,
        }
    }
}

/// Check whether `host` equals `domain` or is a strict subdomain of `domain`.
fn host_matches_domain(host: &str, domain: &str) -> bool {
    if host == domain {
        return true;
    }
    if host.len() > domain.len() && host.ends_with(domain) {
        return host.as_bytes()[host.len() - domain.len() - 1] == b'.';
    }
    false
}

/// Heuristic registrable domain (eTLD+1) used for first-party vs third-party checks.
fn registrable_domain(host: &str) -> &str {
    // IPv4/IPv6 literal: exact match.
    if host.contains(':') || host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return host;
    }

    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() <= 2 {
        return host;
    }

    let two_part_suffix = matches!(
        (labels[labels.len() - 2], labels[labels.len() - 1]),
        ("co", "uk")
            | ("org", "uk")
            | ("gov", "uk")
            | ("ac", "uk")
            | ("com", "au")
            | ("net", "au")
            | ("org", "au")
            | ("co", "jp")
            | ("ne", "jp")
            | ("or", "jp")
            | ("com", "br")
            | ("co", "in")
            | ("net", "in")
            | ("org", "in")
            | ("co", "nz")
    );

    let keep = if two_part_suffix && labels.len() >= 3 {
        3
    } else {
        2
    };
    let start_label = labels.len() - keep;
    let mut offset = 0;
    for l in &labels[..start_label] {
        offset += l.len() + 1;
    }
    &host[offset..]
}

fn is_third_party(req_host: &str, page_host: &str) -> bool {
    if req_host.is_empty() || page_host.is_empty() {
        return false;
    }
    registrable_domain(req_host) != registrable_domain(page_host)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_file_format_and_boilerplate_skip() {
        let blocker = AdBlocker::new();
        let rules = "
# Comment line
0.0.0.0 localhost
127.0.0.1 localhost.localdomain
0.0.0.0 ads.example.com
127.0.0.1 tracker.net # inline comment
::1 metrics.example.org
";
        let stats = blocker.load_rules(rules);
        assert_eq!(stats.blocked_domains, 3);
        assert_eq!(stats.total_rules, 3);

        assert!(blocker.should_block("https://ads.example.com/script.js", None));
        assert!(blocker.should_block("https://tracker.net/pixel.gif", None));
        assert!(blocker.should_block("http://metrics.example.org/collect", None));
        assert!(!blocker.should_block("http://localhost/index.html", None));
        assert!(!blocker.should_block("https://example.com/", None));
    }

    #[test]
    fn easylist_domain_anchor_and_subdomains() {
        let blocker = AdBlocker::new();
        blocker.load_rules("||doubleclick.net^\n||ads.example.com/banner.js\n");

        assert!(blocker.should_block("https://doubleclick.net/", None));
        assert!(blocker.should_block("https://stats.g.doubleclick.net/r/collect", None));
        // Must NOT match partial suffix lookalikes.
        assert!(!blocker.should_block("https://notdoubleclick.net/", None));

        // Domain + path anchor rule.
        assert!(blocker.should_block("https://ads.example.com/banner.js?v=1", None));
        assert!(blocker.should_block("https://cdn.ads.example.com/banner.js", None));
        assert!(!blocker.should_block("https://ads.example.com/content.js", None));
        assert!(!blocker.should_block("https://example.com/banner.js", None));
    }

    #[test]
    fn allowlist_exception_precedence() {
        let blocker = AdBlocker::new();
        blocker.load_rules(
            "
||example.com^
@@||good.example.com^
tracker-pixel.js
@@||trusted.org/tracker-pixel.js
",
        );

        assert!(blocker.should_block("https://ads.example.com/a.js", None));
        assert!(!blocker.should_block("https://good.example.com/a.js", None));
        assert!(!blocker.should_block("https://sub.good.example.com/a.js", None));

        assert!(blocker.should_block("https://evil.org/tracker-pixel.js", None));
        assert!(!blocker.should_block("https://trusted.org/tracker-pixel.js", None));
    }

    #[test]
    fn third_party_and_first_party_options() {
        let blocker = AdBlocker::new();
        blocker.load_rules(
            "
||analytics.example.com^$third-party
||internal.mysite.com^$~third-party
",
        );

        // Third-party: request to analytics.example.com from news.org -> blocked.
        assert!(blocker.should_block("https://analytics.example.com/t.js", Some("news.org")));
        // First-party: request to analytics.example.com from www.example.com -> allowed.
        assert!(!blocker.should_block("https://analytics.example.com/t.js", Some("www.example.com")));
        // Missing page_host does not satisfy $third-party.
        assert!(!blocker.should_block("https://analytics.example.com/t.js", None));

        // $~third-party blocks same-site requests only.
        assert!(blocker.should_block("https://internal.mysite.com/ping", Some("www.mysite.com")));
        assert!(!blocker.should_block("https://internal.mysite.com/ping", Some("other.org")));
    }

    #[test]
    fn domain_include_and_exclude_options() {
        let blocker = AdBlocker::new();
        blocker.load_rules(
            "
||cdn-ads.net^$domain=news.com|blog.org|~safe.news.com
",
        );

        assert!(blocker.should_block("https://cdn-ads.net/ad.js", Some("news.com")));
        assert!(blocker.should_block("https://cdn-ads.net/ad.js", Some("m.news.com")));
        assert!(blocker.should_block("https://cdn-ads.net/ad.js", Some("blog.org")));
        assert!(!blocker.should_block("https://cdn-ads.net/ad.js", Some("safe.news.com")));
        assert!(!blocker.should_block("https://cdn-ads.net/ad.js", Some("other.com")));
        assert!(!blocker.should_block("https://cdn-ads.net/ad.js", None));
    }

    #[test]
    fn plain_substring_rules_case_insensitive() {
        let blocker = AdBlocker::new();
        blocker.load_rules("/adserver/popunder\n*tracking_beacon*\n");

        assert!(blocker.should_block("https://SITE.COM/AdServer/PopUnder?id=9", None));
        assert!(blocker.should_block("https://example.org/js/tracking_beacon.js", None));
        assert!(!blocker.should_block("https://example.org/js/app.js", None));
    }

    #[test]
    fn malformed_empty_and_comment_lines() {
        let blocker = AdBlocker::new();
        let rules = "

! EasyList comment
# Hosts comment
[Adblock Plus 2.0]
example.com##.ad-banner
||
@@
0.0.0.0 not a domain!
$third-party
";
        let stats = blocker.load_rules(rules);
        assert_eq!(stats.total_rules, 0);
        assert!(stats.ignored_lines >= 8);
        assert!(!blocker.should_block("https://example.com/", None));
    }

    #[test]
    fn toggle_enabled_and_clear() {
        let blocker = AdBlocker::new();
        blocker.load_rules("||ads.test^\n");
        assert!(blocker.is_enabled());
        assert!(blocker.should_block("https://ads.test/x.js", None));

        blocker.set_enabled(false);
        assert!(!blocker.is_enabled());
        assert!(!blocker.should_block("https://ads.test/x.js", None));

        blocker.set_enabled(true);
        assert!(blocker.should_block("https://ads.test/x.js", None));

        blocker.clear();
        assert_eq!(blocker.stats().total_rules, 0);
        assert!(!blocker.should_block("https://ads.test/x.js", None));
    }
}
