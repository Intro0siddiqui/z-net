//! Native UDP DNS client with parallel A/AAAA queries, EDNS0, failover, and TCP fallback.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;

use super::wire::{DecodeOutcome, DnsRecord, DnsRecordType, DnsWireCodec};

static TXID_COUNTER: AtomicU16 = AtomicU16::new(0x3141);

fn next_txid() -> u16 {
    let nanos = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() & 0xFFFF) as u16;
    nanos ^ TXID_COUNTER.fetch_add(0x405b, Ordering::Relaxed)
}

/// Parse system nameservers (`/etc/resolv.conf` on Unix), falling back to public DNS if unavailable.
pub fn parse_nameservers() -> Vec<SocketAddr> {
    #[cfg(unix)]
    {
        parse_nameservers_from_file("/etc/resolv.conf")
    }
    #[cfg(not(unix))]
    {
        // Non-Unix (Windows): `/etc/resolv.conf` does not exist; use public DNS fallback.
        parse_nameservers_from_file("")
    }
}

pub fn parse_nameservers_from_file(path: &str) -> Vec<SocketAddr> {
    let mut servers = Vec::new();
    if let Ok(content) = std::fs::read_to_string(path) {
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("nameserver") {
                let mut parts = trimmed.split_whitespace();
                parts.next(); // skip "nameserver"
                if let Some(ip_str) = parts.next() {
                    if let Ok(ip) = ip_str.parse::<IpAddr>() {
                        servers.push(SocketAddr::new(ip, 53));
                    }
                }
            }
        }
    }

    if servers.is_empty() {
        servers.push(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53));
        servers.push(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53));
        servers.push(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1)), 53));
    }

    servers
}

/// Query a single record type across nameservers using an ephemeral UDP socket.
/// Falls back to TCP:53 if the TC (truncation) bit is set.
pub fn resolve_query(
    hostname: &str,
    record_type: DnsRecordType,
    nameservers: &[SocketAddr],
    timeout: Duration,
) -> Result<Vec<DnsRecord>, String> {
    let txid = next_txid();
    // EDNS0 payload size: 1232 bytes (DNS Flag Day standard)
    let query_bytes = DnsWireCodec::encode_query_with_edns(txid, hostname, record_type, 1232);

    let mut last_err = String::from("No nameservers available");

    for ns in nameservers {
        // Bind a dedicated ephemeral socket for this attempt to avoid port/NAT collisions
        let bind_addr = if ns.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
        let sock = match UdpSocket::bind(bind_addr) {
            Ok(s) => s,
            Err(e) => {
                last_err = format!("Failed to bind ephemeral UDP socket: {}", e);
                continue;
            }
        };

        if let Err(e) = sock.set_read_timeout(Some(timeout)) {
            last_err = format!("Failed to set read timeout on UDP socket: {}", e);
            continue;
        }
        if let Err(e) = sock.set_write_timeout(Some(timeout)) {
            last_err = format!("Failed to set write timeout on UDP socket: {}", e);
            continue;
        }

        if let Err(e) = sock.send_to(&query_bytes, ns) {
            last_err = format!("Failed to send DNS query to {}: {}", ns, e);
            continue;
        }

        let mut buf = [0u8; 2048];
        match sock.recv_from(&mut buf) {
            Ok((n, _src)) => {
                match DnsWireCodec::decode_response_checked(&buf[..n], txid) {
                    Ok(DecodeOutcome::Success(records)) => {
                        return Ok(records);
                    }
                    Ok(DecodeOutcome::Truncated) => {
                        // Response was truncated: fall back to TCP:53
                        match resolve_tcp(ns, &query_bytes, txid, timeout) {
                            Ok(records) => return Ok(records),
                            Err(e) => {
                                last_err = format!("TCP fallback to {} failed: {}", ns, e);
                                continue;
                            }
                        }
                    }
                    Err(e) => {
                        last_err = format!("DNS decode error from {}: {}", ns, e);
                        continue;
                    }
                }
            }
            Err(e) => {
                last_err = format!("DNS UDP recv error from {}: {}", ns, e);
                continue;
            }
        }
    }

    Err(last_err)
}

/// Fallback to DNS over TCP (RFC 1035 §4.2.2) when truncated.
pub fn resolve_tcp(
    ns: &SocketAddr,
    query: &[u8],
    expected_id: u16,
    timeout: Duration,
) -> Result<Vec<DnsRecord>, String> {
    use std::io::{Read, Write};
    use std::net::TcpStream;

    let mut stream = TcpStream::connect_timeout(ns, timeout)
        .map_err(|e| format!("TCP connect to {} failed: {}", ns, e))?;
    stream.set_read_timeout(Some(timeout)).ok();
    stream.set_write_timeout(Some(timeout)).ok();

    // 2-byte length prefix
    let mut send_buf = Vec::with_capacity(2 + query.len());
    send_buf.extend_from_slice(&(query.len() as u16).to_be_bytes());
    send_buf.extend_from_slice(query);

    stream
        .write_all(&send_buf)
        .map_err(|e| format!("TCP write to {} failed: {}", ns, e))?;

    let mut len_buf = [0u8; 2];
    stream
        .read_exact(&mut len_buf)
        .map_err(|e| format!("TCP read length from {} failed: {}", ns, e))?;
    let resp_len = u16::from_be_bytes(len_buf) as usize;

    if resp_len < 12 || resp_len > 65535 {
        return Err(format!("Invalid TCP DNS response length: {}", resp_len));
    }

    let mut resp_buf = vec![0u8; resp_len];
    stream
        .read_exact(&mut resp_buf)
        .map_err(|e| format!("TCP read body from {} failed: {}", ns, e))?;

    match DnsWireCodec::decode_response_checked(&resp_buf, expected_id)? {
        DecodeOutcome::Success(records) => Ok(records),
        DecodeOutcome::Truncated => Err("DNS response truncated even over TCP".to_string()),
    }
}

/// Resolve both A and AAAA concurrently using two separate ephemeral UDP sockets
/// (distinct local ports to avoid router/NAT conntrack collisions).
/// On Unix, multiplexes both sockets with a single `libc::poll()` loop so DNS
/// lookups spawn zero transient OS threads.
pub fn resolve_both_parallel(
    hostname: &str,
    nameservers: &[SocketAddr],
    timeout: Duration,
) -> (Result<Vec<DnsRecord>, String>, Result<Vec<DnsRecord>, String>) {
    #[cfg(unix)]
    {
        resolve_both_poll_unix(hostname, nameservers, timeout)
    }
    #[cfg(not(unix))]
    {
        let res_a = resolve_query(hostname, DnsRecordType::A, nameservers, timeout);
        let res_aaaa = resolve_query(hostname, DnsRecordType::AAAA, nameservers, timeout);
        (res_a, res_aaaa)
    }
}

#[cfg(unix)]
struct PendingDnsQuery {
    txid: u16,
    query_bytes: Vec<u8>,
    ns_idx: usize,
    socket: Option<UdpSocket>,
    deadline: std::time::Instant,
    last_err: String,
    result: Option<Result<Vec<DnsRecord>, String>>,
}

#[cfg(unix)]
impl PendingDnsQuery {
    fn new(hostname: &str, record_type: DnsRecordType) -> Self {
        let txid = next_txid();
        let query_bytes = DnsWireCodec::encode_query_with_edns(txid, hostname, record_type, 1232);
        Self {
            txid,
            query_bytes,
            ns_idx: 0,
            socket: None,
            deadline: std::time::Instant::now(),
            last_err: String::from("No nameservers available"),
            result: None,
        }
    }

    fn send_next(&mut self, nameservers: &[SocketAddr], timeout: Duration) {
        self.socket = None;
        while self.ns_idx < nameservers.len() {
            let ns = &nameservers[self.ns_idx];
            self.ns_idx += 1;
            let bind_addr = if ns.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
            let sock = match UdpSocket::bind(bind_addr) {
                Ok(s) => s,
                Err(e) => {
                    self.last_err = format!("Failed to bind ephemeral UDP socket: {}", e);
                    continue;
                }
            };
            if let Err(e) = sock.set_nonblocking(true) {
                self.last_err = format!("Failed to set non-blocking UDP socket: {}", e);
                continue;
            }
            if let Err(e) = sock.set_write_timeout(Some(timeout)) {
                self.last_err = format!("Failed to set write timeout on UDP socket: {}", e);
                continue;
            }
            if let Err(e) = sock.send_to(&self.query_bytes, ns) {
                self.last_err = format!("Failed to send DNS query to {}: {}", ns, e);
                continue;
            }
            self.deadline = std::time::Instant::now() + timeout;
            self.socket = Some(sock);
            return;
        }
        self.result = Some(Err(std::mem::take(&mut self.last_err)));
    }

    fn on_readable(&mut self, nameservers: &[SocketAddr], timeout: Duration) {
        let ns = nameservers[self.ns_idx - 1];
        let mut buf = [0u8; 2048];
        let recv_res = match self.socket.as_ref() {
            Some(s) => s.recv_from(&mut buf),
            None => return,
        };
        match recv_res {
            Ok((n, _)) => match DnsWireCodec::decode_response_checked(&buf[..n], self.txid) {
                Ok(DecodeOutcome::Success(records)) => {
                    self.socket = None;
                    self.result = Some(Ok(records));
                }
                Ok(DecodeOutcome::Truncated) => {
                    self.socket = None;
                    match resolve_tcp(&ns, &self.query_bytes, self.txid, timeout) {
                        Ok(records) => self.result = Some(Ok(records)),
                        Err(e) => {
                            self.last_err = format!("TCP fallback to {} failed: {}", ns, e);
                            self.send_next(nameservers, timeout);
                        }
                    }
                }
                Err(e) => {
                    self.last_err = format!("DNS decode error from {}: {}", ns, e);
                    self.send_next(nameservers, timeout);
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => {
                self.last_err = format!("DNS UDP recv error from {}: {}", ns, e);
                self.send_next(nameservers, timeout);
            }
        }
    }
}

#[cfg(unix)]
fn resolve_both_poll_unix(
    hostname: &str,
    nameservers: &[SocketAddr],
    timeout: Duration,
) -> (Result<Vec<DnsRecord>, String>, Result<Vec<DnsRecord>, String>) {
    use std::os::unix::io::AsRawFd;
    use std::time::Instant;

    let mut q_a = PendingDnsQuery::new(hostname, DnsRecordType::A);
    let mut q_aaaa = PendingDnsQuery::new(hostname, DnsRecordType::AAAA);
    q_a.send_next(nameservers, timeout);
    q_aaaa.send_next(nameservers, timeout);

    // RFC 8305 resolution delay: once IPv4 (A) succeeds, wait at most 50ms for
    // AAAA instead of stalling across all remaining nameservers.
    const AAAA_GRACE_WINDOW: Duration = Duration::from_millis(50);
    let mut aaaa_grace_deadline: Option<Instant> = None;

    while q_a.result.is_none() || q_aaaa.result.is_none() {
        let now = Instant::now();
        if aaaa_grace_deadline.is_none()
            && matches!(&q_a.result, Some(Ok(recs)) if !recs.is_empty())
        {
            let grace = now + AAAA_GRACE_WINDOW;
            aaaa_grace_deadline = Some(grace);
            if q_aaaa.result.is_none() && q_aaaa.deadline > grace {
                q_aaaa.deadline = grace;
            }
        }
        if let Some(grace) = aaaa_grace_deadline {
            if q_aaaa.result.is_none() && now >= grace {
                q_aaaa.socket = None;
                q_aaaa.result = Some(Err("AAAA grace window elapsed after A success".to_string()));
                break;
            }
        }
        if q_a.result.is_none() && q_a.socket.is_some() && now >= q_a.deadline {
            let ns = nameservers[q_a.ns_idx - 1];
            q_a.last_err = format!("DNS UDP timeout from {}", ns);
            q_a.send_next(nameservers, timeout);
        }
        if q_aaaa.result.is_none() && q_aaaa.socket.is_some() && now >= q_aaaa.deadline {
            let ns = nameservers[q_aaaa.ns_idx - 1];
            q_aaaa.last_err = format!("DNS UDP timeout from {}", ns);
            q_aaaa.send_next(nameservers, timeout);
            if let Some(grace) = aaaa_grace_deadline {
                if q_aaaa.deadline > grace {
                    q_aaaa.deadline = grace;
                }
            }
        }

        let mut fds = [libc::pollfd { fd: -1, events: 0, revents: 0 }; 2];
        let mut nfds: usize = 0;
        let mut slot_is_a = [false; 2];
        let mut next_deadline: Option<Instant> = None;

        if q_a.result.is_none() {
            if let Some(ref s) = q_a.socket {
                fds[nfds] = libc::pollfd { fd: s.as_raw_fd(), events: libc::POLLIN, revents: 0 };
                slot_is_a[nfds] = true;
                nfds += 1;
                next_deadline = Some(q_a.deadline);
            }
        }
        if q_aaaa.result.is_none() {
            if let Some(ref s) = q_aaaa.socket {
                fds[nfds] = libc::pollfd { fd: s.as_raw_fd(), events: libc::POLLIN, revents: 0 };
                slot_is_a[nfds] = false;
                nfds += 1;
                next_deadline = Some(match next_deadline {
                    Some(d) => d.min(q_aaaa.deadline),
                    None => q_aaaa.deadline,
                });
            }
        }
        if nfds == 0 {
            break;
        }

        let rem_ms = next_deadline
            .map(|d| d.saturating_duration_since(Instant::now()).as_millis().clamp(1, i32::MAX as u128) as i32)
            .unwrap_or(1);
        // SAFETY: `fds[..nfds]` holds valid stack `pollfd` entries pointing to live sockets owned by `q_a`/`q_aaaa`.
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), nfds as libc::nfds_t, rem_ms) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            if q_a.result.is_none() {
                q_a.result = Some(Err(format!("DNS poll failed: {}", err)));
            }
            if q_aaaa.result.is_none() {
                q_aaaa.result = Some(Err(format!("DNS poll failed: {}", err)));
            }
            break;
        }
        if rc == 0 {
            continue;
        }
        for i in 0..nfds {
            let rev = fds[i].revents;
            let q = if slot_is_a[i] { &mut q_a } else { &mut q_aaaa };
            if (rev & (libc::POLLERR | libc::POLLHUP)) != 0 && (rev & libc::POLLIN) == 0 {
                let ns = nameservers[q.ns_idx - 1];
                q.last_err = format!("DNS UDP socket error/hangup from {}", ns);
                q.send_next(nameservers, timeout);
            } else if (rev & libc::POLLIN) != 0 {
                q.on_readable(nameservers, timeout);
            }
        }
    }

    (
        q_a.result.unwrap_or_else(|| Err(format!("DNS {} query incomplete", hostname))),
        q_aaaa.result.unwrap_or_else(|| Err(format!("DNS {} query incomplete", hostname))),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_nameservers_fallback() {
        let ns = parse_nameservers_from_file("/nonexistent/resolv.conf");
        assert!(!ns.is_empty());
        assert_eq!(ns[0].port(), 53);
    }

    #[test]
    fn test_txid_uniqueness() {
        let id1 = next_txid();
        let id2 = next_txid();
        assert_ne!(id1, id2);
    }
}
