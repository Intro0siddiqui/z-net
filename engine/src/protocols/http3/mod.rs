//! HTTP/3 client protocol implementation over QUIC (RFC 9114) using sans-I/O `quiche`.
//!
//! Uses `quiche::Connection` + `quiche::h3::Connection` backed by the single shared
//! BoringSSL (`boring`) build, with persistent session resumption and streaming callbacks.

use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
#[cfg(unix)]
use std::os::fd::{AsRawFd, RawFd};
#[cfg(windows)]
use std::os::windows::io::{AsRawSocket, RawSocket};
use std::sync::atomic::Ordering;
use std::sync::Arc;
#[cfg(any(not(unix), test))]
use std::time::Duration;
use std::time::Instant;

use quiche::h3::NameValue;

use crate::protocols::compression::StreamDecompressor;
use crate::protocols::dns::DnsResolver;
use crate::protocols::http::client::HttpRequestOptions;
use crate::protocols::tls::{BoringSessionStore, BoringTlsConfig};
use crate::{write_all_to_ring, BodyRingDescriptor};

pub fn encode_varint(val: u64, buf: &mut Vec<u8>) {
    if val < 64 {
        buf.push(val as u8);
    } else if val < 16384 {
        buf.push(0x40 | ((val >> 8) as u8));
        buf.push((val & 0xFF) as u8);
    } else if val < 1073741824 {
        buf.push(0x80 | ((val >> 24) as u8));
        buf.push(((val >> 16) & 0xFF) as u8);
        buf.push(((val >> 8) & 0xFF) as u8);
        buf.push((val & 0xFF) as u8);
    } else {
        buf.push(0xC0 | ((val >> 56) as u8));
        buf.push(((val >> 48) & 0xFF) as u8);
        buf.push(((val >> 40) & 0xFF) as u8);
        buf.push(((val >> 32) & 0xFF) as u8);
        buf.push(((val >> 24) & 0xFF) as u8);
        buf.push(((val >> 16) & 0xFF) as u8);
        buf.push(((val >> 8) & 0xFF) as u8);
        buf.push((val & 0xFF) as u8);
    }
}

pub fn decode_varint(slice: &[u8]) -> Option<(u64, usize)> {
    if slice.is_empty() {
        return None;
    }
    let first = slice[0];
    let prefix = first >> 6;
    let len = match prefix {
        0 => 1,
        1 => 2,
        2 => 4,
        3 => 8,
        _ => unreachable!(),
    };
    if slice.len() < len {
        return None;
    }
    let mut val = (first & 0x3F) as u64;
    for &b in &slice[1..len] {
        val = (val << 8) | (b as u64);
    }
    Some((val, len))
}

pub fn build_http3_frame(frame_type: u64, payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(16 + payload.len());
    encode_varint(frame_type, &mut buf);
    encode_varint(payload.len() as u64, &mut buf);
    buf.extend_from_slice(payload);
    buf
}

/// Build RFC 9114 §6.2.1 HTTP/3 client control stream initialization bytes:
/// stream type `0x00` + `SETTINGS` frame (`0x04`).
pub fn build_control_stream_init() -> Vec<u8> {
    let mut buf = Vec::with_capacity(32);
    encode_varint(0x00, &mut buf);
    let mut settings_payload = Vec::with_capacity(24);
    encode_varint(0x01, &mut settings_payload);
    encode_varint(65536, &mut settings_payload);
    encode_varint(0x06, &mut settings_payload);
    encode_varint(262144, &mut settings_payload);
    encode_varint(0x07, &mut settings_payload);
    encode_varint(100, &mut settings_payload);
    encode_varint(0x537, &mut settings_payload);
    encode_varint(1, &mut settings_payload);
    buf.extend_from_slice(&build_http3_frame(0x04, &settings_payload));
    buf
}

fn generate_scid() -> quiche::ConnectionId<'static> {
    let mut bytes = [0u8; quiche::MAX_CONN_ID_LEN];
    crate::protocols::tls::random_bytes(&mut bytes);
    quiche::ConnectionId::from_vec(bytes.to_vec())
}

/// Non-blocking QUIC handshake state driven by `compio-driver::Proactor` during HEv3 races.
pub struct QuicHandshakeState {
    pub socket: UdpSocket,
    conn: quiche::Connection,
    pub local_addr: SocketAddr,
    pub peer_addr: SocketAddr,
    pub host: String,
    pub session_store: Arc<BoringSessionStore>,
}

impl QuicHandshakeState {
    pub fn timeout(&self) -> Option<std::time::Duration> {
        self.conn.timeout()
    }

    pub fn start(
        host: &str,
        port: u16,
        dns_resolver: &DnsResolver,
        boring_tls: &BoringTlsConfig,
    ) -> Result<Self, String> {
        let addrs = dns_resolver.resolve(host, port)?;
        let server_addr = addrs
            .into_iter()
            .next()
            .ok_or_else(|| format!("No address found for {}:{}", host, port))?;

        let bind_addr = if server_addr.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let socket = UdpSocket::bind(bind_addr).map_err(|e| format!("UDP bind failed: {}", e))?;
        socket
            .set_nonblocking(true)
            .map_err(|e| format!("Failed to set nonblocking UDP: {}", e))?;
        Self::connect_with_socket(socket, server_addr, host, boring_tls)
    }

    pub fn connect_with_socket(
        socket: UdpSocket,
        server_addr: SocketAddr,
        host: &str,
        boring_tls: &BoringTlsConfig,
    ) -> Result<Self, String> {
        let local_addr = socket
            .local_addr()
            .map_err(|e| format!("UDP local_addr failed: {}", e))?;

        let mut config = boring_tls.build_quiche_config()?;
        let scid = generate_scid();
        let mut conn = quiche::connect(Some(host), &scid, local_addr, server_addr, &mut config)
            .map_err(|e| format!("quiche::connect failed: {:?}", e))?;

        // Attempt 0-RTT / 1-RTT session resumption if a persisted ticket exists
        if let Some(ticket) = boring_tls
            .session_store
            .get(&format!("h3:{}:{}", host, server_addr.port()))
        {
            let _ = conn.set_session(&ticket);
        }

        let mut state = Self {
            socket,
            conn,
            local_addr,
            peer_addr: server_addr,
            host: host.to_string(),
            session_store: boring_tls.session_store.clone(),
        };
        state.flush_transmits();
        Ok(state)
    }

    pub fn drive_nonblocking(&mut self) -> i32 {
        let mut processed = 0;
        let mut rx_buf = [0u8; 4096];
        loop {
            match self.socket.recv_from(&mut rx_buf) {
                Ok((len, from)) => {
                    let recv_info = quiche::RecvInfo {
                        from,
                        to: self.local_addr,
                    };
                    let _ = self.conn.recv(&mut rx_buf[..len], recv_info);
                    processed += 1;
                }
                Err(ref e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
        if let Some(timeout) = self.conn.timeout() {
            if timeout.is_zero() {
                self.conn.on_timeout();
            }
        }
        self.flush_transmits();
        processed
    }

    pub fn close_gracefully(&mut self) {
        let _ = self.conn.close(false, 0, b"client closed");
        self.flush_transmits();
    }

    pub fn migrate_socket(&mut self, new_socket: UdpSocket, new_local: SocketAddr) {
        self.socket = new_socket;
        self.local_addr = new_local;
    }

    #[cfg(unix)]
    pub fn raw_fd(&self) -> RawFd {
        self.socket.as_raw_fd()
    }

    #[cfg(windows)]
    pub fn raw_socket(&self) -> RawSocket {
        self.socket.as_raw_socket()
    }

    pub fn flush_transmits(&mut self) {
        let mut out = [0u8; 1350];
        loop {
            match self.conn.send(&mut out) {
                Ok((write, send_info)) => {
                    let _ = self.socket.send_to(&out[..write], send_info.to);
                }
                Err(quiche::Error::Done) => break,
                Err(_) => break,
            }
        }
    }

    /// Drain incoming UDP packets and advance handshake state. Returns `Ok(true)` once established.
    pub fn poll_recv_and_advance(&mut self) -> Result<bool, String> {
        let mut rx_buf = [0u8; 4096];
        loop {
            match self.socket.recv_from(&mut rx_buf) {
                Ok((len, from)) => {
                    let recv_info = quiche::RecvInfo {
                        from,
                        to: self.local_addr,
                    };
                    let _ = self.conn.recv(&mut rx_buf[..len], recv_info);
                }
                Err(ref e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) => return Err(format!("UDP socket error: {}", e)),
            }
        }

        if let Some(timeout) = self.conn.timeout() {
            if timeout.is_zero() {
                self.conn.on_timeout();
            }
        }

        self.flush_transmits();

        if self.conn.is_closed() {
            return Err("QUIC connection closed during handshake".to_string());
        }

        Ok(self.conn.is_established() || self.conn.is_in_early_data())
    }

    pub fn is_failed(&self) -> bool {
        self.conn.is_closed()
    }
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum H3SendBodyStatus {
    Complete,
    Blocked,
    StoppedByPeer,
}

fn drive_h3_send_body(
    h3_conn: &mut quiche::h3::Connection,
    conn: &mut quiche::Connection,
    stream_id: u64,
    body: &[u8],
    body_offset: &mut usize,
) -> Result<H3SendBodyStatus, String> {
    while *body_offset < body.len() {
        match h3_conn.send_body(conn, stream_id, &body[*body_offset..], true) {
            Ok(written) => {
                *body_offset += written;
                if written == 0 {
                    // Flow-control window temporarily exhausted; retry after peer ACKs/window updates.
                    return Ok(H3SendBodyStatus::Blocked);
                }
            }
            Err(quiche::h3::Error::Done) => {
                return Ok(H3SendBodyStatus::Blocked);
            }
            Err(quiche::h3::Error::TransportError(quiche::Error::StreamStopped(_))) => {
                // Server sent STOP_SENDING (e.g. early 413/401/403/302 rejection). Stop sending
                // the request body cleanly without aborting so we can read the server's response.
                return Ok(H3SendBodyStatus::StoppedByPeer);
            }
            Err(e) => {
                return Err(format!(
                    "HTTP/3 send_body failed after {}/{} bytes: {:?}",
                    *body_offset,
                    body.len(),
                    e
                ));
            }
        }
    }
    Ok(H3SendBodyStatus::Complete)
}

fn validate_h3_stream_completion(
    headers_dispatched: bool,
    response_status: u16,
    received_fin: bool,
    expected_content_length: Option<u64>,
    received_wire_body_bytes: u64,
    body_sent: usize,
    body_total: usize,
    body_send_stopped: bool,
) -> Result<(), String> {
    if !headers_dispatched {
        return Err("HTTP/3 stream closed before response headers were received".to_string());
    }
    if !received_fin {
        return Err(format!(
            "HTTP/3 stream closed without FIN after {} body bytes",
            received_wire_body_bytes
        ));
    }
    if let Some(expected) = expected_content_length {
        if received_wire_body_bytes != expected {
            return Err(format!(
                "HTTP/3 response body truncated/mismatched: received {} of {} expected bytes",
                received_wire_body_bytes, expected
            ));
        }
    }
    if body_sent < body_total {
        // Accept an incomplete request upload when the peer sent STOP_SENDING or returned
        // a complete early redirect/error response (>= 300) with FIN.
        let early_server_response = body_send_stopped || response_status >= 300;
        if !early_server_response {
            return Err(format!(
                "HTTP/3 request body truncated: sent {} of {} bytes",
                body_sent, body_total
            ));
        }
    }
    Ok(())
}

pub struct Http3Client;

impl Http3Client {
    /// Execute an HTTP/3 request over an already-established `QuicHandshakeState` using `quiche::h3`.
    pub fn execute_connected_streaming<H, D, C, K>(
        mut state: QuicHandshakeState,
        options: &HttpRequestOptions,
        body_ring: Option<&BodyRingDescriptor>,
        mut on_headers: H,
        mut on_data_chunk: D,
        mut on_complete: C,
        mut is_cancelled: K,
    ) -> Result<bool, String>
    where
        H: FnMut(u16, &str, &[(String, String)]),
        D: FnMut(&[u8]),
        C: FnMut(bool),
        K: FnMut() -> bool,
    {
        // Persist any new session ticket for future 0-RTT/1-RTT resumption
        if let Some(session_bytes) = state.conn.session() {
            state.session_store.insert(
                &format!("h3:{}:{}", state.host, state.peer_addr.port()),
                session_bytes.to_vec(),
            );
        }

        let mut h3_config = quiche::h3::Config::new()
            .map_err(|e| format!("quiche::h3::Config failed: {:?}", e))?;
        // quiche 0.30.2 has no QPACK dynamic table decoder (Decoder::control() is a no-op),
        // so advertising non-zero capacity causes Google/YouTube/googlevideo to fail with
        // QpackDecompressionFailed and silently fall back to h2/h1.
        h3_config.set_qpack_max_table_capacity(0);
        h3_config.set_qpack_blocked_streams(0);
        h3_config.set_max_field_section_size(262144);

        let mut h3_conn = quiche::h3::Connection::with_transport(&mut state.conn, &h3_config)
            .map_err(|e| format!("quiche::h3::Connection failed: {:?}", e))?;

        let url = url::Url::parse(&options.url).map_err(|e| format!("Invalid URL: {}", e))?;
        let mut path_and_query = url.path().to_string();
        if let Some(q) = url.query() {
            path_and_query.push('?');
            path_and_query.push_str(q);
        }
        if path_and_query.is_empty() {
            path_and_query = "/".to_string();
        }

        let authority = match url.port() {
            Some(p) => format!("{}:{}", state.host, p),
            None => state.host.clone(),
        };

        let mut h3_headers = Vec::with_capacity(4 + options.headers.len());
        h3_headers.push(quiche::h3::Header::new(b":method", options.method.as_bytes()));
        h3_headers.push(quiche::h3::Header::new(b":authority", authority.as_bytes()));
        h3_headers.push(quiche::h3::Header::new(b":scheme", url.scheme().as_bytes()));
        h3_headers.push(quiche::h3::Header::new(b":path", path_and_query.as_bytes()));
        for (k, v) in &options.headers {
            h3_headers.push(quiche::h3::Header::new(
                k.to_ascii_lowercase().as_bytes(),
                v.as_bytes(),
            ));
        }

        let req_body: &[u8] = options.body.as_deref().unwrap_or(&[]);
        let mut body_offset: usize = 0;
        let mut body_send_stopped = false;
        let has_body = !req_body.is_empty();
        let req_stream_id = h3_conn
            .send_request(&mut state.conn, &h3_headers, !has_body)
            .map_err(|e| format!("quiche::h3 send_request failed: {:?}", e))?;

        if has_body {
            if matches!(
                drive_h3_send_body(&mut h3_conn, &mut state.conn, req_stream_id, req_body, &mut body_offset)?,
                H3SendBodyStatus::StoppedByPeer
            ) {
                body_send_stopped = true;
            }
        }
        state.flush_transmits();

        let has_range_header = options.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("range"));
        let mut decompressor: Option<StreamDecompressor> = None;
        let mut headers_dispatched = false;
        let mut response_status: u16 = 0;
        let mut expected_content_length: Option<u64> = None;
        let mut received_wire_body_bytes: u64 = 0;
        let mut received_fin = false;
        let mut stream_finished = false;
        let mut rx_buf = [0u8; 4096];
        let request_deadline = Instant::now() + options.timeout;

        while !stream_finished {
            if is_cancelled() {
                return Err("Request cancelled".to_string());
            }
            if Instant::now() > request_deadline {
                if !body_send_stopped && body_offset < req_body.len() {
                    return Err(format!(
                        "HTTP/3 request timed out with truncated POST body: sent {} of {} bytes",
                        body_offset,
                        req_body.len()
                    ));
                }
                return Err("HTTP/3 request timed out".to_string());
            }

            if let Some(ring) = body_ring {
                while ring.should_stop_reading() && !ring.is_closed.load(Ordering::Acquire) {
                    if is_cancelled() {
                        return Err("Request cancelled".to_string());
                    }
                    ring.wait_drain(5);
                }
            }

            let mut got_packet = false;
            loop {
                match state.socket.recv_from(&mut rx_buf) {
                    Ok((len, from)) => {
                        got_packet = true;
                        let recv_info = quiche::RecvInfo {
                            from,
                            to: state.local_addr,
                        };
                        let _ = state.conn.recv(&mut rx_buf[..len], recv_info);
                    }
                    Err(ref e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) => return Err(format!("UDP receive error: {}", e)),
                }
            }

            if !body_send_stopped && body_offset < req_body.len() {
                if matches!(
                    drive_h3_send_body(&mut h3_conn, &mut state.conn, req_stream_id, req_body, &mut body_offset)?,
                    H3SendBodyStatus::StoppedByPeer
                ) {
                    body_send_stopped = true;
                }
            }

            loop {
                match h3_conn.poll(&mut state.conn) {
                    Ok((sid, quiche::h3::Event::Headers { list, more_frames })) if sid == req_stream_id => {
                        let mut status: u16 = 200;
                        let mut headers_vec = Vec::with_capacity(list.len());
                        for hdr in list {
                            let name = String::from_utf8_lossy(hdr.name()).to_string();
                            let value = String::from_utf8_lossy(hdr.value()).to_string();
                            if name == ":status" {
                                status = value.parse::<u16>().unwrap_or(200);
                            } else if !name.starts_with(':') {
                                headers_vec.push((name, value));
                            }
                        }

                        // RFC 9114 §4.1: Ignore interim 1xx informational responses (e.g. 103 Early Hints)
                        // without setting headers_dispatched so the final response headers are dispatched.
                        if (100..200).contains(&status) {
                            continue;
                        }

                        if !headers_dispatched {
                            let is_head_or_status_no_body = options.method.eq_ignore_ascii_case("HEAD")
                                || (100..200).contains(&status)
                                || status == 204
                                || status == 304;
                            if !is_head_or_status_no_body {
                                if let Some((_, cl_val)) = headers_vec
                                    .iter()
                                    .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                                {
                                    if let Ok(cl) = cl_val.trim().parse::<u64>() {
                                        expected_content_length = Some(cl);
                                    }
                                }
                            }
                            let is_no_body_response = is_head_or_status_no_body
                                || !more_frames
                                || expected_content_length == Some(0);

                            let should_decompress = options.transparent_decompression
                                && !has_range_header
                                && status != 206
                                && !is_no_body_response;
                            if should_decompress {
                                if let Some(dec) = StreamDecompressor::new_for_headers(&headers_vec) {
                                    decompressor = Some(dec);
                                }
                            }
                            if decompressor.is_some() {
                                headers_vec.retain(|(k, _)| {
                                    !k.eq_ignore_ascii_case("content-encoding")
                                        && !k.eq_ignore_ascii_case("content-length")
                                });
                            }
                            response_status = status;
                            on_headers(status, "", &headers_vec);
                            headers_dispatched = true;
                        }
                    }
                    Ok((sid, quiche::h3::Event::Data)) if sid == req_stream_id => {
                        let mut body_buf = [0u8; 8192];
                        loop {
                            match h3_conn.recv_body(&mut state.conn, sid, &mut body_buf) {
                                Ok(0) => break,
                                Ok(read) => {
                                    received_wire_body_bytes += read as u64;
                                    let chunk = &body_buf[..read];
                                    if let Some(ref mut dec) = decompressor {
                                        dec.feed(chunk, |decompressed| {
                                            if let Some(ring) = body_ring {
                                                write_all_to_ring(ring, decompressed);
                                            }
                                            on_data_chunk(decompressed);
                                        })?;
                                    } else {
                                        if let Some(ring) = body_ring {
                                            write_all_to_ring(ring, chunk);
                                        }
                                        on_data_chunk(chunk);
                                    }
                                }
                                Err(quiche::h3::Error::Done) => break,
                                Err(e) => return Err(format!("quiche::h3 recv_body error: {:?}", e)),
                            }
                        }
                    }
                    Ok((sid, quiche::h3::Event::Finished)) if sid == req_stream_id => {
                        received_fin = true;
                        stream_finished = true;
                        break;
                    }
                    Ok((sid, quiche::h3::Event::Reset(err_code))) if sid == req_stream_id => {
                        return Err(format!("HTTP/3 stream reset by peer (error code {})", err_code));
                    }
                    Ok((goaway_id, quiche::h3::Event::GoAway)) => {
                        if req_stream_id >= goaway_id {
                            return Err(format!(
                                "HTTP/3 GOAWAY rejected stream {} (goaway_id={})",
                                req_stream_id, goaway_id
                            ));
                        }
                        // Active stream below GOAWAY ID may still complete cleanly; continue polling.
                    }
                    Ok(_) => {}
                    Err(quiche::h3::Error::Done) => break,
                    Err(e) => return Err(format!("quiche::h3 poll error: {:?}", e)),
                }
            }

            if let Some(timeout) = state.conn.timeout() {
                if timeout.is_zero() {
                    state.conn.on_timeout();
                }
            }
            state.flush_transmits();

            if state.conn.is_closed() && !stream_finished {
                if !body_send_stopped && body_offset < req_body.len() {
                    return Err(format!(
                        "HTTP/3 connection closed with truncated request body: sent {} of {} bytes",
                        body_offset,
                        req_body.len()
                    ));
                }
                if !headers_dispatched {
                    return Err("HTTP/3 connection closed before response headers".to_string());
                }
                return Err(format!(
                    "HTTP/3 connection closed before stream finished (received {} body bytes without FIN)",
                    received_wire_body_bytes
                ));
            } else if !got_packet && !stream_finished {
                let wait_ms: i32 = state
                    .conn
                    .timeout()
                    .map(|d| d.as_millis().clamp(1, 25) as i32)
                    .unwrap_or(15);
                #[cfg(unix)]
                {
                    use std::os::unix::io::AsRawFd;
                    let mut pfd = libc::pollfd {
                        fd: state.socket.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    // SAFETY: `pfd` references the live `state.socket` descriptor for this call.
                    unsafe {
                        libc::poll(&mut pfd, 1, wait_ms);
                    }
                }
                #[cfg(not(unix))]
                {
                    std::thread::sleep(Duration::from_millis(wait_ms as u64));
                }
            }
        }

        validate_h3_stream_completion(
            headers_dispatched,
            response_status,
            received_fin,
            expected_content_length,
            received_wire_body_bytes,
            body_offset,
            req_body.len(),
            body_send_stopped,
        )?;

        if let Some(dec) = decompressor.take() {
            dec.finish(|decompressed| {
                if let Some(ring) = body_ring {
                    write_all_to_ring(ring, decompressed);
                }
                on_data_chunk(decompressed);
            })?;
        }

        on_complete(false);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_varint_roundtrip() {
        let test_values = [0, 1, 25, 63, 64, 16383, 16384, 1073741823, 1073741824, 4611686018427387903];
        for &val in &test_values {
            let mut buf = Vec::new();
            encode_varint(val, &mut buf);
            let (decoded, len) = decode_varint(&buf).expect("decode");
            assert_eq!(decoded, val);
            assert_eq!(len, buf.len());
        }
    }

    #[test]
    fn test_build_http3_frame() {
        let payload = b"hello http3";
        let frame = build_http3_frame(0x00, payload);
        let (ftype, tlen) = decode_varint(&frame).unwrap();
        assert_eq!(ftype, 0x00);
        let (flen, llen) = decode_varint(&frame[tlen..]).unwrap();
        assert_eq!(flen, payload.len() as u64);
        assert_eq!(&frame[tlen + llen..], payload);
    }

    #[test]
    fn test_build_control_stream_init() {
        let init = build_control_stream_init();
        assert!(init.len() > 3);
        let (stream_type, tlen) = decode_varint(&init).unwrap();
        assert_eq!(stream_type, 0x00);
        let (frame_type, flen) = decode_varint(&init[tlen..]).unwrap();
        assert_eq!(frame_type, 0x04);
        let (payload_len, plen) = decode_varint(&init[tlen + flen..]).unwrap();
        assert_eq!(payload_len as usize, init.len() - (tlen + flen + plen));
    }

    #[test]
    fn test_build_quiche_config_with_boring_tls() {
        let store = Arc::new(BoringSessionStore::in_memory());
        let boring_tls = BoringTlsConfig::new(
            crate::protocols::tls::TlsFingerprintProfile::Chrome,
            store,
        )
        .expect("boring tls init");
        assert!(boring_tls.build_quiche_config().is_ok());
    }

    #[test]
    fn test_validate_h3_stream_completion_rejects_missing_fin_and_truncation() {
        // Missing FIN after headers/data
        let err = validate_h3_stream_completion(true, 200, false, Some(10), 10, 0, 0, false).unwrap_err();
        assert!(err.contains("without FIN"), "unexpected err: {}", err);

        // Truncated Content-Length even with FIN
        let err = validate_h3_stream_completion(true, 200, true, Some(100), 42, 0, 0, false).unwrap_err();
        assert!(err.contains("42 of 100"), "unexpected err: {}", err);

        // Truncated POST body on 200 OK without STOP_SENDING
        let err = validate_h3_stream_completion(true, 200, true, Some(2), 2, 128, 4096, false).unwrap_err();
        assert!(err.contains("128 of 4096"), "unexpected err: {}", err);

        // Early 413 error response with FIN and partial POST upload must be accepted
        assert!(validate_h3_stream_completion(true, 413, true, Some(17), 17, 64, 4096, true).is_ok());
        assert!(validate_h3_stream_completion(true, 413, true, Some(17), 17, 64, 4096, false).is_ok());

        // Valid complete response
        assert!(validate_h3_stream_completion(true, 200, true, Some(42), 42, 4096, 4096, false).is_ok());
    }

    /// Generate an ephemeral self-signed X.509 cert + private key pair using `boring`
    /// and write them to temp PEM files for in-process QUIC/HTTP3 loopback tests.
    fn make_test_quic_cert_files(tag: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        use boring::asn1::Asn1Time;
        use boring::bn::BigNum;
        use boring::hash::MessageDigest;
        use boring::pkey::PKey;
        use boring::rsa::Rsa;
        use boring::x509::{X509Builder, X509NameBuilder};

        let rsa = Rsa::generate(2048).expect("rsa gen");
        let pkey = PKey::from_rsa(rsa).expect("pkey");

        let mut name = X509NameBuilder::new().expect("name builder");
        name.append_entry_by_text("CN", "localhost").expect("cn");
        let name = name.build();

        let mut builder = X509Builder::new().expect("x509 builder");
        builder.set_version(2).expect("v3");
        let serial = BigNum::from_u32(1).expect("bn").to_asn1_integer().expect("asn1");
        builder.set_serial_number(&serial).expect("serial");
        builder.set_subject_name(&name).expect("subject");
        builder.set_issuer_name(&name).expect("issuer");
        builder.set_pubkey(&pkey).expect("pubkey");
        let not_before = Asn1Time::days_from_now(0).expect("not before");
        let not_after = Asn1Time::days_from_now(1).expect("not after");
        builder.set_not_before(&not_before).expect("set not before");
        builder.set_not_after(&not_after).expect("set not after");
        builder.sign(&pkey, MessageDigest::sha256()).expect("sign");
        let cert = builder.build();

        let dir = std::env::temp_dir();
        let pid = std::process::id();
        let cert_path = dir.join(format!("znet_h3_test_{}_{}.crt", pid, tag));
        let key_path = dir.join(format!("znet_h3_test_{}_{}.key", pid, tag));
        std::fs::write(&cert_path, cert.to_pem().expect("cert pem")).expect("write cert");
        std::fs::write(&key_path, pkey.private_key_to_pem_pkcs8().expect("key pem")).expect("write key");
        (cert_path, key_path)
    }

    enum MockH3ServerBehavior {
        /// Send headers + partial body, then close QUIC connection without sending stream FIN.
        CloseWithoutFin,
        /// Send headers advertising Content-Length: 100, send only 10 bytes with FIN=true.
        TruncatedContentLengthWithFin,
        /// Configure tiny stream flow-control window and close connection before full POST body is sent.
        TruncatePostBody,
        /// Echo full request body back with matching Content-Length and FIN=true.
        CompleteEcho,
        /// Send 103 Early Hints headers followed by final 200 OK + body + FIN.
        EarlyHintsThenOk,
        /// Send 304 Not Modified with Content-Encoding: gzip and Content-Length: 512 (no body).
        NotModifiedGzip,
        /// Configure tiny stream flow-control window, send STOP_SENDING + early 413 response + FIN.
        Early413OnPost,
    }

    struct LoopbackH3Outcome {
        res: Result<bool, String>,
        status: u16,
        header_callbacks: usize,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        completed: bool,
    }

    fn run_loopback_h3_test_full(
        tag: &str,
        behavior: MockH3ServerBehavior,
        method: &str,
        req_body: Option<Vec<u8>>,
    ) -> LoopbackH3Outcome {
        let (cert_path, key_path) = make_test_quic_cert_files(tag);
        let server_sock = UdpSocket::bind("127.0.0.1:0").expect("bind server udp");
        server_sock.set_nonblocking(true).expect("server nonblocking");
        let server_addr = server_sock.local_addr().expect("server addr");

        let client_sock = UdpSocket::bind("127.0.0.1:0").expect("bind client udp");
        client_sock.set_nonblocking(true).expect("client nonblocking");
        let client_addr = client_sock.local_addr().expect("client addr");

        let cert_path_srv = cert_path.clone();
        let key_path_srv = key_path.clone();

        let server_thread = std::thread::spawn(move || {
            let mut srv_cfg = quiche::Config::new(quiche::PROTOCOL_VERSION).expect("srv cfg");
            srv_cfg
                .load_cert_chain_from_pem_file(cert_path_srv.to_str().unwrap())
                .expect("load cert");
            srv_cfg
                .load_priv_key_from_pem_file(key_path_srv.to_str().unwrap())
                .expect("load key");
            srv_cfg.set_application_protos(quiche::h3::APPLICATION_PROTOCOL).expect("alpn");
            srv_cfg.set_max_idle_timeout(5_000);
            srv_cfg.set_max_recv_udp_payload_size(1350);
            srv_cfg.set_max_send_udp_payload_size(1350);
            srv_cfg.set_initial_max_data(1_000_000);
            match behavior {
                MockH3ServerBehavior::TruncatePostBody | MockH3ServerBehavior::Early413OnPost => {
                    // Tiny bidirectional stream flow-control window so a multi-KB POST cannot fit in one write.
                    srv_cfg.set_initial_max_stream_data_bidi_remote(64);
                }
                _ => {
                    srv_cfg.set_initial_max_stream_data_bidi_remote(1_000_000);
                }
            }
            srv_cfg.set_initial_max_stream_data_bidi_local(1_000_000);
            srv_cfg.set_initial_max_stream_data_uni(1_000_000);
            srv_cfg.set_initial_max_streams_bidi(16);
            srv_cfg.set_initial_max_streams_uni(16);

            let mut conn: Option<quiche::Connection> = None;
            let mut h3_conn: Option<quiche::h3::Connection> = None;
            let mut rx_buf = [0u8; 4096];
            let mut tx_buf = [0u8; 1350];
            let mut received_req_body = Vec::new();
            let mut responded = false;
            let deadline = Instant::now() + Duration::from_secs(5);

            while Instant::now() < deadline {
                loop {
                    match server_sock.recv_from(&mut rx_buf) {
                        Ok((len, from)) => {
                            if conn.is_none() {
                                let _hdr = quiche::Header::from_slice(&mut rx_buf[..len], quiche::MAX_CONN_ID_LEN)
                                    .expect("parse initial hdr");
                                let scid = generate_scid();
                                let mut c = quiche::accept(&scid, None, server_addr, from, &mut srv_cfg)
                                    .expect("quiche accept");
                                let _ = c.recv(
                                    &mut rx_buf[..len],
                                    quiche::RecvInfo { from, to: server_addr },
                                );
                                conn = Some(c);
                            } else if let Some(ref mut c) = conn {
                                let _ = c.recv(
                                    &mut rx_buf[..len],
                                    quiche::RecvInfo { from, to: server_addr },
                                );
                            }
                        }
                        Err(ref e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(_) => break,
                    }
                }

                if let Some(ref mut c) = conn {
                    if c.is_established() && h3_conn.is_none() {
                        let h3_cfg = quiche::h3::Config::new().expect("h3 cfg");
                        h3_conn = Some(quiche::h3::Connection::with_transport(c, &h3_cfg).expect("h3 srv"));
                    }

                    if let Some(ref mut h3) = h3_conn {
                        loop {
                            match h3.poll(c) {
                                Ok((sid, quiche::h3::Event::Headers { .. })) => {
                                    match behavior {
                                        MockH3ServerBehavior::CloseWithoutFin => {
                                            let hdrs = vec![
                                                quiche::h3::Header::new(b":status", b"200"),
                                                quiche::h3::Header::new(b"content-length", b"50"),
                                            ];
                                            let _ = h3.send_response(c, sid, &hdrs, false);
                                            let _ = h3.send_body(c, sid, b"partial-no-fin", false);
                                            // Flush partial data first, then close QUIC connection cleanly without stream FIN.
                                            while let Ok((w, info)) = c.send(&mut tx_buf) {
                                                let _ = server_sock.send_to(&tx_buf[..w], info.to);
                                            }
                                            let _ = c.close(true, 0, b"closing without fin");
                                            responded = true;
                                        }
                                        MockH3ServerBehavior::TruncatedContentLengthWithFin => {
                                            let hdrs = vec![
                                                quiche::h3::Header::new(b":status", b"200"),
                                                quiche::h3::Header::new(b"content-length", b"100"),
                                            ];
                                            let _ = h3.send_response(c, sid, &hdrs, false);
                                            let _ = h3.send_body(c, sid, b"0123456789", true);
                                            responded = true;
                                        }
                                        MockH3ServerBehavior::TruncatePostBody => {
                                            // Close the connection before expanding stream flow-control window.
                                            let _ = c.close(true, 0, b"closing mid post");
                                            responded = true;
                                        }
                                        MockH3ServerBehavior::CompleteEcho => {}
                                        MockH3ServerBehavior::EarlyHintsThenOk => {
                                            let hints = vec![
                                                quiche::h3::Header::new(b":status", b"103"),
                                                quiche::h3::Header::new(b"link", b"</style.css>; rel=preload; as=style"),
                                            ];
                                            h3.send_response(c, sid, &hints, false).expect("send 103 hints");
                                            let ok_hdrs = vec![
                                                quiche::h3::Header::new(b":status", b"200"),
                                                quiche::h3::Header::new(b"content-length", b"9"),
                                            ];
                                            h3.send_additional_headers(c, sid, &ok_hdrs, false, false).expect("send final 200");
                                            let _ = h3.send_body(c, sid, b"hints-ok!", true);
                                            responded = true;
                                        }
                                        MockH3ServerBehavior::NotModifiedGzip => {
                                            let hdrs = vec![
                                                quiche::h3::Header::new(b":status", b"304"),
                                                quiche::h3::Header::new(b"content-encoding", b"gzip"),
                                                quiche::h3::Header::new(b"content-length", b"512"),
                                            ];
                                            let _ = h3.send_response(c, sid, &hdrs, true);
                                            responded = true;
                                        }
                                        MockH3ServerBehavior::Early413OnPost => {
                                            // Stop reading the request body (STOP_SENDING) and immediately send 413 + FIN.
                                            let _ = c.stream_shutdown(sid, quiche::Shutdown::Read, 0x0100);
                                            let err_body = b"Payload Too Large";
                                            let len_str = err_body.len().to_string();
                                            let hdrs = vec![
                                                quiche::h3::Header::new(b":status", b"413"),
                                                quiche::h3::Header::new(b"content-length", len_str.as_bytes()),
                                            ];
                                            let _ = h3.send_response(c, sid, &hdrs, false);
                                            let _ = h3.send_body(c, sid, err_body, true);
                                            responded = true;
                                        }
                                    }
                                }
                                Ok((sid, quiche::h3::Event::Data)) => {
                                    let mut b = [0u8; 4096];
                                    while let Ok(n) = h3.recv_body(c, sid, &mut b) {
                                        received_req_body.extend_from_slice(&b[..n]);
                                    }
                                }
                                Ok((sid, quiche::h3::Event::Finished)) => {
                                    if matches!(behavior, MockH3ServerBehavior::CompleteEcho) && !responded {
                                        let len_str = received_req_body.len().to_string();
                                        let hdrs = vec![
                                            quiche::h3::Header::new(b":status", b"200"),
                                            quiche::h3::Header::new(b"content-length", len_str.as_bytes()),
                                        ];
                                        let _ = h3.send_response(c, sid, &hdrs, false);
                                        let _ = h3.send_body(c, sid, &received_req_body, true);
                                        responded = true;
                                    }
                                }
                                Ok(_) => {}
                                Err(quiche::h3::Error::Done) => break,
                                Err(_) => break,
                            }
                        }
                    }

                    if let Some(t) = c.timeout() {
                        if t.is_zero() {
                            c.on_timeout();
                        }
                    }
                    while let Ok((w, info)) = c.send(&mut tx_buf) {
                        let _ = server_sock.send_to(&tx_buf[..w], info.to);
                    }
                    if c.is_closed() && responded {
                        break;
                    }
                }
                std::thread::sleep(Duration::from_millis(2));
            }
        });

        // Build client QUIC connection with verify_peer(false) for self-signed loopback cert
        let mut cli_cfg = quiche::Config::new(quiche::PROTOCOL_VERSION).expect("cli cfg");
        cli_cfg.verify_peer(false);
        cli_cfg.set_application_protos(quiche::h3::APPLICATION_PROTOCOL).expect("alpn");
        cli_cfg.set_max_idle_timeout(5_000);
        cli_cfg.set_max_recv_udp_payload_size(1350);
        cli_cfg.set_max_send_udp_payload_size(1350);
        cli_cfg.set_initial_max_data(1_000_000);
        cli_cfg.set_initial_max_stream_data_bidi_local(1_000_000);
        cli_cfg.set_initial_max_stream_data_bidi_remote(1_000_000);
        cli_cfg.set_initial_max_stream_data_uni(1_000_000);
        cli_cfg.set_initial_max_streams_bidi(16);
        cli_cfg.set_initial_max_streams_uni(16);

        let scid = generate_scid();
        let conn = quiche::connect(Some("localhost"), &scid, client_addr, server_addr, &mut cli_cfg)
            .expect("quiche connect");

        let mut state = QuicHandshakeState {
            socket: client_sock,
            conn,
            local_addr: client_addr,
            peer_addr: server_addr,
            host: "localhost".to_string(),
            session_store: Arc::new(BoringSessionStore::in_memory()),
        };
        state.flush_transmits();

        let hs_deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < hs_deadline {
            if state.poll_recv_and_advance().expect("handshake advance") {
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(state.conn.is_established(), "QUIC loopback handshake must establish");

        let url = format!("https://localhost:{}/test", server_addr.port());
        let mut opts = HttpRequestOptions::new(method, &url);
        opts.timeout = Duration::from_secs(3);
        if let Some(b) = req_body {
            opts = opts.body(b);
        }

        let mut resp_status = 0u16;
        let mut header_callbacks = 0usize;
        let mut resp_headers = Vec::new();
        let mut resp_body = Vec::new();
        let mut completed = false;
        let res = Http3Client::execute_connected_streaming(
            state,
            &opts,
            None,
            |status, _reason, headers| {
                header_callbacks += 1;
                resp_status = status;
                resp_headers = headers.to_vec();
            },
            |chunk| resp_body.extend_from_slice(chunk),
            |_ka| completed = true,
            || false,
        );

        let _ = server_thread.join();
        let _ = std::fs::remove_file(&cert_path);
        let _ = std::fs::remove_file(&key_path);

        LoopbackH3Outcome {
            res,
            status: resp_status,
            header_callbacks,
            headers: resp_headers,
            body: resp_body,
            completed,
        }
    }

    fn run_loopback_h3_test(
        tag: &str,
        behavior: MockH3ServerBehavior,
        method: &str,
        req_body: Option<Vec<u8>>,
    ) -> (Result<bool, String>, Vec<u8>, bool) {
        let out = run_loopback_h3_test_full(tag, behavior, method, req_body);
        (out.res, out.body, out.completed)
    }

    #[test]
    fn test_h3_stream_close_without_fin_returns_err() {
        let (res, _body, completed) =
            run_loopback_h3_test("close_no_fin", MockH3ServerBehavior::CloseWithoutFin, "GET", None);
        assert!(res.is_err(), "HTTP/3 close without FIN must return Err, got: {:?}", res);
        let err = res.unwrap_err();
        assert!(
            err.contains("without FIN") || err.contains("closed"),
            "unexpected err: {}",
            err
        );
        assert!(!completed, "on_complete must not fire when stream closes without FIN");
    }

    #[test]
    fn test_h3_truncated_content_length_with_fin_returns_err() {
        let (res, _body, completed) = run_loopback_h3_test(
            "trunc_cl",
            MockH3ServerBehavior::TruncatedContentLengthWithFin,
            "GET",
            None,
        );
        assert!(res.is_err(), "HTTP/3 truncated Content-Length must return Err, got: {:?}", res);
        let err = res.unwrap_err();
        assert!(
            err.contains("10 of 100") || err.contains("truncated") || err.contains("mismatch"),
            "unexpected err: {}",
            err
        );
        assert!(!completed, "on_complete must not fire on truncated Content-Length");
    }

    #[test]
    fn test_h3_post_body_truncation_returns_err() {
        let payload = vec![b'A'; 4096];
        let (res, _body, completed) = run_loopback_h3_test(
            "trunc_post",
            MockH3ServerBehavior::TruncatePostBody,
            "POST",
            Some(payload),
        );
        assert!(res.is_err(), "HTTP/3 truncated POST body must return Err, got: {:?}", res);
        let err = res.unwrap_err();
        assert!(
            err.contains("truncated") || err.contains("send_body") || err.contains("closed"),
            "unexpected err: {}",
            err
        );
        assert!(!completed, "on_complete must not fire when POST body is truncated");
    }

    #[test]
    fn test_h3_complete_post_and_response_succeeds() {
        let payload = b"hello complete http3 post payload".to_vec();
        let (res, body, completed) = run_loopback_h3_test(
            "complete_echo",
            MockH3ServerBehavior::CompleteEcho,
            "POST",
            Some(payload.clone()),
        );
        assert!(res.is_ok(), "complete HTTP/3 POST/response must succeed, got: {:?}", res);
        assert!(completed, "on_complete must fire on complete HTTP/3 response");
        assert_eq!(body, payload);
    }

    #[test]
    fn test_h3_103_early_hints_before_200_ok() {
        let out = run_loopback_h3_test_full(
            "h3_103_hints",
            MockH3ServerBehavior::EarlyHintsThenOk,
            "GET",
            None,
        );
        assert!(out.res.is_ok(), "H3 103 + 200 must succeed, got: {:?}", out.res);
        assert_eq!(out.header_callbacks, 1, "on_headers must fire once for final 200 OK");
        assert_eq!(out.status, 200);
        assert_eq!(out.body, b"hints-ok!");
        assert!(out.completed);
    }

    #[test]
    fn test_h3_304_with_content_encoding_gzip_preserves_headers() {
        let out = run_loopback_h3_test_full(
            "h3_304_gzip",
            MockH3ServerBehavior::NotModifiedGzip,
            "GET",
            None,
        );
        assert!(out.res.is_ok(), "H3 304 with Content-Encoding: gzip must succeed, got: {:?}", out.res);
        assert_eq!(out.status, 304);
        assert!(out.body.is_empty());
        assert!(out.completed);
        assert!(
            out.headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("content-encoding") && v == "gzip"),
            "Content-Encoding must be preserved on 304, got: {:?}",
            out.headers
        );
        assert!(
            out.headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("content-length") && v == "512"),
            "Content-Length must be preserved on 304, got: {:?}",
            out.headers
        );
    }

    #[test]
    fn test_h3_early_413_on_post_succeeds_with_stream_stopped() {
        let payload = vec![b'X'; 4096];
        let out = run_loopback_h3_test_full(
            "h3_early_413",
            MockH3ServerBehavior::Early413OnPost,
            "POST",
            Some(payload),
        );
        assert!(out.res.is_ok(), "H3 early 413 on POST must succeed, got: {:?}", out.res);
        assert_eq!(out.status, 413);
        assert_eq!(out.body, b"Payload Too Large");
        assert!(out.completed);
    }
}
