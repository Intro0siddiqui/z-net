/// Result of feeding bytes into the HTTP/1.1 response state machine.
#[derive(Debug, PartialEq)]
pub enum Http1FeedResult {
    /// Need more data from the network to make progress.
    NeedMoreData,
    /// Response headers have been parsed. Carries (status_code, reason, headers, is_chunked, content_length, keep_alive).
    HeadersParsed {
        status_code: u16,
        reason: String,
        headers: Vec<(String, String)>,
        is_chunked: bool,
        content_length: Option<usize>,
        keep_alive: bool,
    },
    /// A slice of decoded body bytes is ready for delivery to the consumer.
    BodyData(Vec<u8>),
    /// The entire response (including all body bytes) has been received.
    Complete {
        keep_alive: bool,
    },
}

#[derive(Debug, PartialEq, Clone, Copy)]
enum ChunkState {
    ReadSize,
    ReadData(usize),
    ReadCrlf,
    ReadTrailers,
}

#[derive(Debug, PartialEq)]
enum ParserState {
    AwaitingHeaders,
    FixedBody { remaining: usize },
    ChunkedBody { state: ChunkState },
    CloseDelimited,
    Finished,
}

/// Maximum buffered HTTP/1.1 response header block size (64 KiB).
const MAX_HEADER_BUFFER_BYTES: usize = 64 * 1024;
/// Maximum buffered HTTP/1.1 chunk size line length (4 KiB).
const MAX_CHUNK_SIZE_LINE_BYTES: usize = 4 * 1024;
/// Maximum total buffered HTTP/1.1 chunk trailer bytes (64 KiB).
const MAX_TRAILER_BUFFER_BYTES: usize = 64 * 1024;
/// Maximum number of interim 1xx informational responses (excluding 101) per request.
const MAX_INTERIM_RESPONSES: usize = 8;

/// A robust, zero-allocation-where-possible HTTP/1.1 response parser and state machine.
pub struct Http1ResponseParser {
    state: ParserState,
    buffer: Vec<u8>,
    keep_alive: bool,
    is_head: bool,
    interim_count: usize,
    trailers_bytes: usize,
}

impl Default for Http1ResponseParser {
    fn default() -> Self {
        Self::new()
    }
}

impl Http1ResponseParser {
    pub fn new() -> Self {
        Self::new_for_method(false)
    }

    /// Create a parser configured for whether the corresponding request method is HEAD.
    /// Per RFC 9110 §9.3.2, responses to HEAD requests never contain a message body
    /// even when Content-Length > 0 or Transfer-Encoding: chunked is present.
    pub fn new_for_method(is_head: bool) -> Self {
        Self {
            state: ParserState::AwaitingHeaders,
            buffer: Vec::with_capacity(4096),
            keep_alive: true,
            is_head,
            interim_count: 0,
            trailers_bytes: 0,
        }
    }

    /// Reset parser for reusing on a pooled keep-alive connection.
    pub fn reset(&mut self) {
        self.state = ParserState::AwaitingHeaders;
        self.buffer.clear();
        self.keep_alive = true;
        self.is_head = false;
        self.interim_count = 0;
        self.trailers_bytes = 0;
    }

    /// Feed incoming network bytes into the parser.
    pub fn feed(&mut self, chunk: &[u8]) -> Result<Vec<Http1FeedResult>, &'static str> {
        self.buffer.extend_from_slice(chunk);
        let mut results = Vec::new();

        loop {
            match self.state {
                ParserState::AwaitingHeaders => {
                    let mut headers_storage = [httparse::EMPTY_HEADER; 64];
                    let mut resp = httparse::Response::new(&mut headers_storage);

                    match resp.parse(&self.buffer) {
                        Ok(httparse::Status::Complete(header_len)) => {
                            if header_len > MAX_HEADER_BUFFER_BYTES {
                                return Err("HTTP response headers exceeded maximum size");
                            }
                            let status = resp.code.ok_or("Missing HTTP status code")?;
                            let reason = resp.reason.unwrap_or("").to_string();

                            let mut headers = Vec::with_capacity(resp.headers.len());
                            let mut is_chunked = false;
                            let mut content_length = None;
                            let mut conn_close = false;
                            let mut conn_keep_alive = false;

                            for h in resp.headers.iter() {
                                let name = h.name.to_string();
                                let raw_val = String::from_utf8_lossy(h.value);
                                let val = raw_val.trim().to_string();

                                if name.eq_ignore_ascii_case("transfer-encoding") {
                                    for part in raw_val.split(',') {
                                        let token = part.trim_matches(|c| c == ' ' || c == '\t');
                                        if token.is_empty() {
                                            continue;
                                        }
                                        if is_chunked {
                                            // RFC 9112 §6.3: chunked must be the final transfer
                                            // coding and appear at most once.
                                            return Err("Invalid Transfer-Encoding header: chunked must be final");
                                        }
                                        if token.eq_ignore_ascii_case("chunked") {
                                            is_chunked = true;
                                        }
                                    }
                                } else if name.eq_ignore_ascii_case("content-length") {
                                    // RFC 9110 §8.6: a Content-Length value may be a
                                    // comma-separated list, and repeated headers are
                                    // equivalent to one list. Every value must parse
                                    // strictly (trimming only HTTP OWS: SP / HTAB) and
                                    // all values must agree; conflicting or invalid
                                    // values are a smuggling risk, so reject instead
                                    // of silently overwriting/ignoring.
                                    for part in raw_val.split(',') {
                                        let part = part.trim_matches(|c| c == ' ' || c == '\t');
                                        // RFC 9110 §8.6 grammar is 1*DIGIT: reject
                                        // empty, signed ("+5"), and any other
                                        // non-digit form even if usize parsing
                                        // would accept it.
                                        if part.is_empty()
                                            || !part.bytes().all(|b| b.is_ascii_digit())
                                        {
                                            return Err("Invalid Content-Length header");
                                        }
                                        let len: usize = part
                                            .parse()
                                            .map_err(|_| "Invalid Content-Length header")?;
                                        match content_length {
                                            Some(prev) if prev != len => {
                                                return Err("Conflicting Content-Length headers");
                                            }
                                            _ => content_length = Some(len),
                                        }
                                    }
                                } else if name.eq_ignore_ascii_case("connection") {
                                    for token in raw_val.split(',') {
                                        let t = token.trim_matches(|c| c == ' ' || c == '\t');
                                        if t.eq_ignore_ascii_case("close") {
                                            conn_close = true;
                                        } else if t.eq_ignore_ascii_case("keep-alive") {
                                            conn_keep_alive = true;
                                        }
                                    }
                                }
                                headers.push((name, val));
                            }

                            // HTTP/1.1 defaults to keep-alive unless "Connection: close" is specified.
                            // HTTP/1.0 defaults to close unless "Connection: keep-alive" is specified.
                            let is_http_10 = resp.version == Some(0);
                            self.keep_alive = if is_http_10 {
                                conn_keep_alive
                            } else {
                                !conn_close
                            };

                            // RFC 9110 §15.2: Interim 1xx informational responses (other than 101
                            // Switching Protocols) have no body and are followed by another response
                            // on the same connection. Drain the interim header block and keep reading.
                            if (100..200).contains(&status) && status != 101 {
                                self.interim_count += 1;
                                if self.interim_count > MAX_INTERIM_RESPONSES {
                                    return Err("Too many interim 1xx HTTP responses");
                                }
                                self.buffer.drain(0..header_len);
                                self.state = ParserState::AwaitingHeaders;
                                self.keep_alive = true;
                                continue;
                            }

                            // RFC 9110 §15.2.2: 101 Switching Protocols upgrades the connection to a
                            // different protocol, so it must never be returned to the HTTP/1.1 keep-alive pool.
                            if status == 101 {
                                self.keep_alive = false;
                            }

                            // RFC 9112 §6.3: A response carrying both Transfer-Encoding: chunked
                            // and Content-Length is a framing-ambiguity risk; disable keep-alive.
                            if is_chunked && content_length.is_some() {
                                self.keep_alive = false;
                            }

                            // Check for responses that must NOT have a message body (RFC 9110 §9.3.2, §6.4.1)
                            let is_no_body = self.is_head || status == 101 || status == 204 || status == 304;

                            // RFC 9112 §6.3: Transfer-Encoding: chunked takes precedence over Content-Length
                            // (including Content-Length: 0).
                            let next_state = if is_no_body {
                                ParserState::Finished
                            } else if is_chunked {
                                ParserState::ChunkedBody {
                                    state: ChunkState::ReadSize,
                                }
                            } else if content_length == Some(0) {
                                ParserState::Finished
                            } else if let Some(len) = content_length {
                                ParserState::FixedBody { remaining: len }
                            } else {
                                ParserState::CloseDelimited
                            };

                            self.state = next_state;
                            // Drain header bytes from buffer, retaining any initial body bytes
                            self.buffer.drain(0..header_len);

                            results.push(Http1FeedResult::HeadersParsed {
                                status_code: status,
                                reason,
                                headers,
                                is_chunked,
                                content_length,
                                keep_alive: self.keep_alive,
                            });

                            if self.state == ParserState::Finished {
                                results.push(Http1FeedResult::Complete {
                                    keep_alive: self.keep_alive,
                                });
                                break;
                            }
                        }
                        Ok(httparse::Status::Partial) => {
                            if self.buffer.len() > MAX_HEADER_BUFFER_BYTES {
                                return Err("HTTP response headers exceeded maximum size");
                            }
                            results.push(Http1FeedResult::NeedMoreData);
                            break;
                        }
                        Err(_) => return Err("Failed to parse HTTP headers"),
                    }
                }

                ParserState::FixedBody { ref mut remaining } => {
                    if self.buffer.is_empty() {
                        results.push(Http1FeedResult::NeedMoreData);
                        break;
                    }

                    let available = self.buffer.len();
                    let to_take = (*remaining).min(available);
                    let body_data: Vec<u8> = self.buffer.drain(0..to_take).collect();
                    *remaining -= to_take;

                    results.push(Http1FeedResult::BodyData(body_data));

                    if *remaining == 0 {
                        self.state = ParserState::Finished;
                        results.push(Http1FeedResult::Complete {
                            keep_alive: self.keep_alive,
                        });
                        break;
                    }
                }

                ParserState::ChunkedBody { ref mut state } => {
                    match *state {
                        ChunkState::ReadSize => {
                            // Find "\r\n" terminating the chunk-size line
                            if let Some(pos) = find_crlf(&self.buffer) {
                                if pos > MAX_CHUNK_SIZE_LINE_BYTES {
                                    return Err("HTTP chunk size line exceeded maximum size");
                                }
                                let line = &self.buffer[..pos];
                                // Chunk size may be followed by optional chunk extensions: ";foo=bar"
                                let size_str = match line.split(|&b| b == b';').next() {
                                    Some(s) => std::str::from_utf8(s).map_err(|_| "Invalid UTF-8 in chunk size")?.trim(),
                                    None => "",
                                };
                                let chunk_size = usize::from_str_radix(size_str, 16)
                                    .map_err(|_| "Invalid hex in chunk size")?;

                                // Drain size line + \r\n
                                self.buffer.drain(0..pos + 2);

                                if chunk_size == 0 {
                                    *state = ChunkState::ReadTrailers;
                                } else {
                                    *state = ChunkState::ReadData(chunk_size);
                                }
                            } else {
                                if self.buffer.len() > MAX_CHUNK_SIZE_LINE_BYTES {
                                    return Err("HTTP chunk size line exceeded maximum size");
                                }
                                results.push(Http1FeedResult::NeedMoreData);
                                break;
                            }
                        }

                        ChunkState::ReadData(remaining) => {
                            if self.buffer.is_empty() {
                                results.push(Http1FeedResult::NeedMoreData);
                                break;
                            }

                            let to_take = remaining.min(self.buffer.len());
                            let data: Vec<u8> = self.buffer.drain(0..to_take).collect();
                            results.push(Http1FeedResult::BodyData(data));

                            let new_remaining = remaining - to_take;
                            if new_remaining == 0 {
                                *state = ChunkState::ReadCrlf;
                            } else {
                                *state = ChunkState::ReadData(new_remaining);
                            }
                        }

                        ChunkState::ReadCrlf => {
                            if self.buffer.len() >= 2 {
                                if &self.buffer[..2] == b"\r\n" {
                                    self.buffer.drain(0..2);
                                    *state = ChunkState::ReadSize;
                                } else {
                                    return Err("Missing CRLF after chunk data");
                                }
                            } else {
                                results.push(Http1FeedResult::NeedMoreData);
                                break;
                            }
                        }

                        ChunkState::ReadTrailers => {
                            // Trailers terminate on an empty line "\r\n"
                            if self.buffer.starts_with(b"\r\n") {
                                self.buffer.drain(0..2);
                                self.trailers_bytes = 0;
                                self.state = ParserState::Finished;
                                results.push(Http1FeedResult::Complete {
                                    keep_alive: self.keep_alive,
                                });
                                break;
                            } else if let Some(pos) = find_crlf(&self.buffer) {
                                self.trailers_bytes = self.trailers_bytes.saturating_add(pos + 2);
                                if self.trailers_bytes > MAX_TRAILER_BUFFER_BYTES {
                                    return Err("HTTP chunk trailers exceeded maximum size");
                                }
                                // Skip trailer line
                                self.buffer.drain(0..pos + 2);
                            } else {
                                if self.trailers_bytes.saturating_add(self.buffer.len()) > MAX_TRAILER_BUFFER_BYTES {
                                    return Err("HTTP chunk trailers exceeded maximum size");
                                }
                                results.push(Http1FeedResult::NeedMoreData);
                                break;
                            }
                        }
                    }
                }

                ParserState::CloseDelimited => {
                    if self.buffer.is_empty() {
                        results.push(Http1FeedResult::NeedMoreData);
                        break;
                    }
                    let data = std::mem::take(&mut self.buffer);
                    results.push(Http1FeedResult::BodyData(data));
                }

                ParserState::Finished => {
                    break;
                }
            }
        }

        Ok(results)
    }

    /// Notify that the connection reached EOF (useful for close-delimited streams).
    pub fn on_eof(&mut self) -> Vec<Http1FeedResult> {
        let mut results = Vec::new();
        if let ParserState::CloseDelimited = self.state {
            if !self.buffer.is_empty() {
                results.push(Http1FeedResult::BodyData(std::mem::take(&mut self.buffer)));
            }
            self.state = ParserState::Finished;
            results.push(Http1FeedResult::Complete { keep_alive: false });
        }
        results
    }

    /// Returns a descriptive error if the parser is in an incomplete state upon EOF.
    pub fn unexpected_eof_reason(&self) -> Option<String> {
        match self.state {
            ParserState::Finished | ParserState::CloseDelimited => None,
            ParserState::AwaitingHeaders => Some(
                "Unexpected EOF before HTTP/1.1 response headers were received".to_string(),
            ),
            ParserState::FixedBody { remaining } => Some(format!(
                "Unexpected EOF: truncated HTTP/1.1 body ({} bytes remaining before Content-Length)",
                remaining
            )),
            ParserState::ChunkedBody { .. } => Some(
                "Unexpected EOF: truncated HTTP/1.1 chunked response body".to_string(),
            ),
        }
    }
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

/// Format an authority for the `Host` header (and absolute-form request
/// targets): bare `host` when `port` is the scheme default (80 for http,
/// 443 for https), otherwise `host:port`. IPv6 hosts must already be
/// bracketed, as `Url::host_str` returns them.
pub fn host_authority(host: &str, port: u16, is_tls: bool) -> String {
    let formatted_host = if host.contains(':') && !host.starts_with('[') && !host.ends_with(']') {
        format!("[{}]", host)
    } else {
        host.to_string()
    };
    let default_port = if is_tls { 443 } else { 80 };
    if port == default_port {
        formatted_host
    } else {
        format!("{}:{}", formatted_host, port)
    }
}

/// Builds an HTTP/1.1 wire-formatted request with strict insertion-order header preservation.
pub struct Http1RequestBuilder<'a> {
    method: &'a str,
    path: &'a str,
    headers: Vec<(String, String)>,
    body: Option<&'a [u8]>,
}

impl<'a> Http1RequestBuilder<'a> {
    pub fn new(method: &'a str, path: &'a str) -> Self {
        Self {
            method,
            path,
            headers: Vec::new(),
            body: None,
        }
    }

    /// Append a header while preserving exact insertion order.
    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_string(), value.to_string()));
        self
    }

    pub fn body(mut self, body: &'a [u8]) -> Self {
        self.body = Some(body);
        self
    }

    /// Serialize into the HTTP/1.1 wire protocol buffer, preserving outgoing header order.
    /// The Host header carries `host:port` whenever `port` is not the default for the scheme.
    pub fn serialize(mut self, host: &str, port: u16, is_tls: bool, keep_alive: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(512);

        // 1. Request Line
        out.extend_from_slice(self.method.as_bytes());
        out.push(b' ');
        out.extend_from_slice(self.path.as_bytes());
        out.extend_from_slice(b" HTTP/1.1\r\n");

        // 2. Host Header (RFC 7230 mandatory)
        if !self.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host")) {
            out.extend_from_slice(b"Host: ");
            out.extend_from_slice(host_authority(host, port, is_tls).as_bytes());
            out.extend_from_slice(b"\r\n");
        }

        // 3. Connection Header
        if !self.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("connection")) {
            if keep_alive {
                out.extend_from_slice(b"Connection: keep-alive\r\n");
            } else {
                out.extend_from_slice(b"Connection: close\r\n");
            }
        }

        // 4. Body Content-Length
        if let Some(b) = self.body {
            if !self.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("content-length")) {
                let cl = format!("Content-Length: {}\r\n", b.len());
                out.extend_from_slice(cl.as_bytes());
            }
        }

        // 5. User custom headers in exact insertion order
        for (k, v) in self.headers.drain(..) {
            out.extend_from_slice(k.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(v.as_bytes());
            out.extend_from_slice(b"\r\n");
        }

        out.extend_from_slice(b"\r\n");

        // 6. Append body payload if present
        if let Some(b) = self.body {
            out.extend_from_slice(b);
        }

        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_serialize_get_request() {
        let req = Http1RequestBuilder::new("GET", "/index.html")
            .header("User-Agent", "Zawra/1.0")
            .serialize("example.com", 80, false, true);

        let req_str = String::from_utf8(req).unwrap();
        assert!(req_str.starts_with("GET /index.html HTTP/1.1\r\n"));
        assert!(req_str.contains("Host: example.com\r\n"));
        assert!(req_str.contains("Connection: keep-alive\r\n"));
        assert!(req_str.contains("User-Agent: Zawra/1.0\r\n"));
        assert!(req_str.ends_with("\r\n\r\n"));
    }

    #[test]
    fn test_serialize_host_includes_non_default_port() {
        let host_of = |req: Vec<u8>| {
            String::from_utf8(req)
                .unwrap()
                .lines()
                .find(|l| l.starts_with("Host: "))
                .unwrap()
                .to_string()
        };

        // IPv4 with a non-default http port.
        assert_eq!(
            host_of(Http1RequestBuilder::new("GET", "/").serialize("127.0.0.1", 8080, false, true)),
            "Host: 127.0.0.1:8080"
        );
        // Default http/https ports stay bare.
        assert_eq!(
            host_of(Http1RequestBuilder::new("GET", "/").serialize("example.com", 80, false, true)),
            "Host: example.com"
        );
        assert_eq!(
            host_of(Http1RequestBuilder::new("GET", "/").serialize("example.com", 443, true, true)),
            "Host: example.com"
        );
        // Non-default https port is kept.
        assert_eq!(
            host_of(Http1RequestBuilder::new("GET", "/").serialize("example.com", 8443, true, true)),
            "Host: example.com:8443"
        );
        // Bracketed IPv6 literal keeps its brackets before the port.
        assert_eq!(
            host_of(Http1RequestBuilder::new("GET", "/").serialize("[::1]", 8080, false, true)),
            "Host: [::1]:8080"
        );
        assert_eq!(
            host_of(Http1RequestBuilder::new("GET", "/").serialize("[::1]", 80, false, true)),
            "Host: [::1]"
        );
    }

    #[test]
    fn test_h1_request_builder_preserves_header_order() {
        let req = Http1RequestBuilder::new("GET", "/fingerprint")
            .header("Host", "example.com")
            .header("Connection", "keep-alive")
            .header("sec-ch-ua", "\"Chromium\";v=\"131\"")
            .header("sec-ch-ua-mobile", "?0")
            .header("User-Agent", "Mozilla/5.0")
            .header("Accept", "text/html,*/*;q=0.8")
            .header("Accept-Language", "en-US,en;q=0.9")
            .serialize("example.com", 80, false, true);

        let req_str = String::from_utf8(req).unwrap();
        let expected = concat!(
            "GET /fingerprint HTTP/1.1\r\n",
            "Host: example.com\r\n",
            "Connection: keep-alive\r\n",
            "sec-ch-ua: \"Chromium\";v=\"131\"\r\n",
            "sec-ch-ua-mobile: ?0\r\n",
            "User-Agent: Mozilla/5.0\r\n",
            "Accept: text/html,*/*;q=0.8\r\n",
            "Accept-Language: en-US,en;q=0.9\r\n",
            "\r\n"
        );
        assert_eq!(req_str, expected);
    }

    #[test]
    fn test_serialize_post_request_with_body() {
        let payload = b"{\"key\":\"value\"}";
        let req = Http1RequestBuilder::new("POST", "/api/submit")
            .header("Content-Type", "application/json")
            .body(payload)
            .serialize("api.example.com", 443, true, false);

        let req_str = String::from_utf8(req).unwrap();
        assert!(req_str.starts_with("POST /api/submit HTTP/1.1\r\n"));
        assert!(req_str.contains("Host: api.example.com\r\n"));
        assert!(req_str.contains("Connection: close\r\n"));
        assert!(req_str.contains("Content-Length: 15\r\n"));
        assert!(req_str.ends_with("\r\n{\"key\":\"value\"}"));
    }

    #[test]
    fn test_parse_fixed_content_length_response() {
        let mut parser = Http1ResponseParser::new();
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 11\r\n\r\nHello World";

        let events = parser.feed(raw).expect("parse response");
        assert_eq!(events.len(), 3);

        match &events[0] {
            Http1FeedResult::HeadersParsed { status_code, content_length, .. } => {
                assert_eq!(*status_code, 200);
                assert_eq!(*content_length, Some(11));
            }
            _ => panic!("Expected HeadersParsed"),
        }

        assert_eq!(events[1], Http1FeedResult::BodyData(b"Hello World".to_vec()));
        assert_eq!(events[2], Http1FeedResult::Complete { keep_alive: true });
    }

    #[test]
    fn test_parse_chunked_transfer_encoding_response() {
        let mut parser = Http1ResponseParser::new();
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n6\r\npedia \r\nE\r\nin \r\n\r\nchunks.\r\n0\r\n\r\n";

        let events = parser.feed(raw).expect("parse chunked");

        let mut combined_body = Vec::new();
        let mut completed = false;

        for event in events {
            match event {
                Http1FeedResult::HeadersParsed { is_chunked, .. } => {
                    assert!(is_chunked);
                }
                Http1FeedResult::BodyData(chunk) => {
                    combined_body.extend_from_slice(&chunk);
                }
                Http1FeedResult::Complete { keep_alive } => {
                    assert!(keep_alive);
                    completed = true;
                }
                Http1FeedResult::NeedMoreData => {}
            }
        }

        assert!(completed, "chunked stream must complete");
        assert_eq!(
            String::from_utf8(combined_body).unwrap(),
            "Wikipedia in \r\n\r\nchunks."
        );
    }

    #[test]
    fn test_parse_chunked_with_extensions_and_trailers() {
        let mut parser = Http1ResponseParser::new();
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=foo\r\nhello\r\n0\r\nTrailer-Key: Value\r\n\r\n";

        let events = parser.feed(raw).expect("parse chunked with ext");
        let mut combined = Vec::new();
        for ev in events {
            if let Http1FeedResult::BodyData(d) = ev {
                combined.extend_from_slice(&d);
            }
        }
        assert_eq!(combined, b"hello");
    }

    #[test]
    fn test_chunked_streaming_across_network_packets() {
        let mut parser = Http1ResponseParser::new();

        // Packet 1: Partial headers
        let ev1 = parser.feed(b"HTTP/1.1 200 OK\r\nTransfer-").unwrap();
        assert_eq!(ev1, vec![Http1FeedResult::NeedMoreData]);

        // Packet 2: Rest of headers + part of first chunk size
        let ev2 = parser.feed(b"Encoding: chunked\r\n\r\n4").unwrap();
        assert!(matches!(ev2[0], Http1FeedResult::HeadersParsed { .. }));

        // Packet 3: Rest of chunk size + chunk data
        let ev3 = parser.feed(b"\r\nTest\r\n0\r\n\r\n").unwrap();
        assert_eq!(ev3[0], Http1FeedResult::BodyData(b"Test".to_vec()));
        assert_eq!(ev3[1], Http1FeedResult::Complete { keep_alive: true });
    }

    #[test]
    fn test_parse_head_response_with_content_length_and_chunked() {
        // HEAD with Content-Length > 0 must complete immediately after headers.
        let mut parser = Http1ResponseParser::new_for_method(true);
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 4096\r\n\r\n";
        let events = parser.feed(raw).expect("parse HEAD with Content-Length");
        assert_eq!(events.len(), 2);
        match &events[0] {
            Http1FeedResult::HeadersParsed { status_code, content_length, .. } => {
                assert_eq!(*status_code, 200);
                assert_eq!(*content_length, Some(4096));
            }
            other => panic!("Expected HeadersParsed, got {:?}", other),
        }
        assert_eq!(events[1], Http1FeedResult::Complete { keep_alive: true });
        assert!(parser.unexpected_eof_reason().is_none());

        // HEAD with Transfer-Encoding: chunked must also complete immediately after headers.
        let mut parser_chunked = Http1ResponseParser::new_for_method(true);
        let raw_chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        let events_chunked = parser_chunked.feed(raw_chunked).expect("parse HEAD with chunked");
        assert_eq!(events_chunked.len(), 2);
        assert!(matches!(events_chunked[0], Http1FeedResult::HeadersParsed { status_code: 200, is_chunked: true, .. }));
        assert_eq!(events_chunked[1], Http1FeedResult::Complete { keep_alive: true });
    }

    #[test]
    fn test_parse_chunked_takes_precedence_over_content_length_zero() {
        let mut parser = Http1ResponseParser::new();
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        let events = parser.feed(raw).expect("parse chunked over CL: 0");
        assert!(matches!(
            events[0],
            Http1FeedResult::HeadersParsed {
                status_code: 200,
                is_chunked: true,
                keep_alive: false,
                ..
            }
        ));
        assert_eq!(events[1], Http1FeedResult::BodyData(b"hello".to_vec()));
        assert_eq!(events[2], Http1FeedResult::Complete { keep_alive: false });
    }

    #[test]
    fn test_parse_103_early_hints_before_200_ok() {
        // Coalesced in a single packet
        let mut parser = Http1ResponseParser::new();
        let raw = concat!(
            "HTTP/1.1 103 Early Hints\r\n",
            "Link: </style.css>; rel=preload; as=style\r\n\r\n",
            "HTTP/1.1 200 OK\r\n",
            "Content-Length: 5\r\n\r\n",
            "hello"
        );
        let events = parser.feed(raw.as_bytes()).expect("parse 103 + 200");
        assert_eq!(events.len(), 3);
        match &events[0] {
            Http1FeedResult::HeadersParsed { status_code, .. } => assert_eq!(*status_code, 200),
            other => panic!("Expected final 200 HeadersParsed, got {:?}", other),
        }
        assert_eq!(events[1], Http1FeedResult::BodyData(b"hello".to_vec()));
        assert_eq!(events[2], Http1FeedResult::Complete { keep_alive: true });

        // Split across packets
        let mut parser_split = Http1ResponseParser::new();
        let ev1 = parser_split
            .feed(b"HTTP/1.1 103 Early Hints\r\nLink: </app.js>; rel=preload\r\n\r\n")
            .expect("parse interim 103");
        assert_eq!(ev1, vec![Http1FeedResult::NeedMoreData]);

        let ev2 = parser_split
            .feed(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .expect("parse final 200");
        assert_eq!(ev2.len(), 3);
        assert!(matches!(ev2[0], Http1FeedResult::HeadersParsed { status_code: 200, .. }));
        assert_eq!(ev2[1], Http1FeedResult::BodyData(b"ok".to_vec()));
        assert_eq!(ev2[2], Http1FeedResult::Complete { keep_alive: true });
    }

    #[test]
    fn test_conflicting_content_length_rejected() {
        // Two headers with different values.
        let mut parser = Http1ResponseParser::new();
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello!";
        assert_eq!(parser.feed(raw), Err("Conflicting Content-Length headers"));

        // Comma-separated list with different values in one header.
        let mut parser = Http1ResponseParser::new();
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 5, 6\r\n\r\nhello!";
        assert_eq!(parser.feed(raw), Err("Conflicting Content-Length headers"));

        // Conflict across a list and a separate header.
        let mut parser = Http1ResponseParser::new();
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 5, 5\r\nContent-Length: 6\r\n\r\nhello!";
        assert_eq!(parser.feed(raw), Err("Conflicting Content-Length headers"));
    }

    #[test]
    fn test_identical_duplicate_content_length_accepted() {
        // Comma-separated identical values.
        let mut parser = Http1ResponseParser::new();
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 5, 5\r\n\r\nhello";
        let events = parser.feed(raw).expect("identical list CL must parse");
        assert!(matches!(events[0], Http1FeedResult::HeadersParsed { content_length: Some(5), .. }));

        // Two headers with identical values.
        let mut parser = Http1ResponseParser::new();
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello";
        let events = parser.feed(raw).expect("identical duplicate CL must parse");
        assert!(matches!(events[0], Http1FeedResult::HeadersParsed { content_length: Some(5), .. }));
        assert_eq!(events[1], Http1FeedResult::BodyData(b"hello".to_vec()));

        // List plus header, all identical (with surrounding whitespace).
        let mut parser = Http1ResponseParser::new();
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 5 , 5\r\nContent-Length: 5\r\n\r\nhello";
        let events = parser.feed(raw).expect("identical mixed CL must parse");
        assert!(matches!(events[0], Http1FeedResult::HeadersParsed { content_length: Some(5), .. }));
    }

    #[test]
    fn test_invalid_content_length_rejected() {
        for raw in [
            &b"HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\nhello"[..],
            b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\nhello",
            b"HTTP/1.1 200 OK\r\nContent-Length: 5, x\r\n\r\nhello",
            b"HTTP/1.1 200 OK\r\nContent-Length: 5,\r\n\r\nhello",
            b"HTTP/1.1 200 OK\r\nContent-Length: 5.5\r\n\r\nhello",
            b"HTTP/1.1 200 OK\r\nContent-Length: +5\r\n\r\nhello",
        ] {
            let mut parser = Http1ResponseParser::new();
            assert_eq!(
                parser.feed(raw),
                Err("Invalid Content-Length header"),
                "input: {:?}",
                String::from_utf8_lossy(raw)
            );
        }
    }

    #[test]
    fn test_parse_101_switching_protocols_disables_keep_alive() {
        let mut parser = Http1ResponseParser::new();
        let raw = concat!(
            "HTTP/1.1 101 Switching Protocols\r\n",
            "Upgrade: websocket\r\n",
            "Connection: Upgrade\r\n",
            "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"
        );
        let events = parser.feed(raw.as_bytes()).expect("parse 101 Switching Protocols");
        assert_eq!(events.len(), 2);
        match &events[0] {
            Http1FeedResult::HeadersParsed {
                status_code,
                keep_alive,
                ..
            } => {
                assert_eq!(*status_code, 101);
                assert!(!keep_alive);
            }
            other => panic!("Expected 101 HeadersParsed, got {:?}", other),
        }
        assert_eq!(events[1], Http1FeedResult::Complete { keep_alive: false });
        assert!(parser.unexpected_eof_reason().is_none());
    }

    #[test]
    fn test_h1_content_length_trims_only_http_ows() {
        let mut parser = Http1ResponseParser::new();
        let ok_raw = b"HTTP/1.1 200 OK\r\nContent-Length: \t 5 \t\r\n\r\nhello";
        let events = parser.feed(ok_raw).expect("OWS around Content-Length must be accepted");
        assert_eq!(events[1], Http1FeedResult::BodyData(b"hello".to_vec()));

        // Vertical tab (0x0b) and form feed (0x0c) are NOT HTTP OWS and must be rejected.
        for bad in [
            b"HTTP/1.1 200 OK\r\nContent-Length: \x0b5\r\n\r\nhello".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\x0c\r\n\r\nhello".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 5, \x0b5\r\n\r\nhello".as_slice(),
        ] {
            let mut p = Http1ResponseParser::new();
            assert!(p.feed(bad).is_err(), "non-OWS whitespace in Content-Length must be rejected");
        }
    }

    #[test]
    fn test_host_authority_brackets_bare_ipv6_literals() {
        assert_eq!(host_authority("::1", 80, false), "[::1]");
        assert_eq!(host_authority("::1", 8080, false), "[::1]:8080");
        assert_eq!(host_authority("2001:db8::1", 443, true), "[2001:db8::1]");
        assert_eq!(host_authority("2001:db8::1", 8443, true), "[2001:db8::1]:8443");
        assert_eq!(host_authority("[::1]", 80, false), "[::1]");
        assert_eq!(host_authority("[::1]", 8080, false), "[::1]:8080");
    }

    #[test]
    fn test_h1_header_buffer_cap() {
        let mut parser = Http1ResponseParser::new();
        let mut big = b"HTTP/1.1 200 OK\r\nX-Pad: ".to_vec();
        big.resize(MAX_HEADER_BUFFER_BYTES + 1, b'A');
        assert_eq!(
            parser.feed(&big),
            Err("HTTP response headers exceeded maximum size")
        );
    }

    #[test]
    fn test_h1_interim_1xx_limit() {
        let mut parser = Http1ResponseParser::new();
        let interim = b"HTTP/1.1 103 Early Hints\r\nLink: </a>; rel=preload\r\n\r\n";
        for _ in 0..MAX_INTERIM_RESPONSES {
            assert_eq!(parser.feed(interim), Ok(vec![Http1FeedResult::NeedMoreData]));
        }
        assert_eq!(
            parser.feed(interim),
            Err("Too many interim 1xx HTTP responses")
        );
    }

    #[test]
    fn test_h1_chunk_size_and_trailer_caps() {
        let mut p1 = Http1ResponseParser::new();
        assert!(p1.feed(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n").is_ok());
        let big_size = vec![b'0'; MAX_CHUNK_SIZE_LINE_BYTES + 1];
        assert_eq!(
            p1.feed(&big_size),
            Err("HTTP chunk size line exceeded maximum size")
        );

        let mut p2 = Http1ResponseParser::new();
        assert!(p2.feed(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n").is_ok());
        let big_trailer = vec![b'X'; MAX_TRAILER_BUFFER_BYTES + 1];
        assert_eq!(
            p2.feed(&big_trailer),
            Err("HTTP chunk trailers exceeded maximum size")
        );
    }

    #[test]
    fn test_h1_connection_and_te_token_lists() {
        let mut parser = Http1ResponseParser::new();
        let raw = b"HTTP/1.1 200 OK\r\nConnection: Upgrade, close\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n";
        let events = parser.feed(raw).expect("parse token lists");
        assert!(matches!(
            events[0],
            Http1FeedResult::HeadersParsed {
                is_chunked: true,
                keep_alive: false,
                ..
            }
        ));
    }
}
