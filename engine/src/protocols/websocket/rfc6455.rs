//! RFC 6455 sans-I/O WebSocket handshake and frame codec.
//!
//! Pure-Rust implementation with zero new crate dependencies (uses a tiny
//! RFC 3174 SHA-1 helper and the existing `base64` dependency).

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;

use super::frame::{Opcode, MAX_FRAME_PAYLOAD_BYTES};

/// RFC 6455 §1.3 magic GUID appended to `Sec-WebSocket-Key`.
pub const WS_ACCEPT_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Maximum control frame payload size per RFC 6455 §5.5.
pub const MAX_CONTROL_FRAME_PAYLOAD_BYTES: usize = 125;

/// Errors returned by RFC 6455 framing/handshake operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rfc6455Error {
    InvalidArgument,
    BufferTooSmall,
    InvalidOpcode(u8),
    ReservedBitsSet(u8),
    MaskedServerFrame,
    FragmentedControlFrame,
    ControlPayloadTooLarge(usize),
    NonCanonicalLength,
    PayloadTooLarge(u64),
    LengthOverflow,
}

impl Rfc6455Error {
    /// Convert to a negative C ABI status code.
    pub fn to_c_error(self) -> isize {
        match self {
            Self::InvalidArgument => -1,
            Self::BufferTooSmall => -2,
            Self::InvalidOpcode(_)
            | Self::ReservedBitsSet(_)
            | Self::MaskedServerFrame
            | Self::FragmentedControlFrame
            | Self::ControlPayloadTooLarge(_)
            | Self::NonCanonicalLength
            | Self::PayloadTooLarge(_)
            | Self::LengthOverflow => -3,
        }
    }
}

/// Pure-Rust RFC 3174 SHA-1 digest (20 bytes).
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 80];
    for chunk in msg.chunks_exact(64) {
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDCu32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

/// Compute the RFC 6455 §1.3 `Sec-WebSocket-Accept` value for `key`.
pub fn compute_accept_key(key: &str) -> String {
    let mut input = Vec::with_capacity(key.len() + WS_ACCEPT_GUID.len());
    input.extend_from_slice(key.as_bytes());
    input.extend_from_slice(WS_ACCEPT_GUID.as_bytes());
    let digest = sha1(&input);
    BASE64_STANDARD.encode(digest)
}

/// Verify a server's `Sec-WebSocket-Accept` header against the client's `Sec-WebSocket-Key`.
pub fn verify_accept_key(key: &str, accept: &str) -> Result<bool, Rfc6455Error> {
    if key.is_empty() || accept.is_empty() {
        return Err(Rfc6455Error::InvalidArgument);
    }
    let expected = compute_accept_key(key);
    let actual = accept.trim();
    if expected.len() != actual.len() {
        return Ok(false);
    }
    // Constant-time equality comparison.
    let mut diff = 0u8;
    for (a, b) in expected.bytes().zip(actual.bytes()) {
        diff |= a ^ b;
    }
    Ok(diff == 0)
}

fn contains_crlf_or_nul(s: &str) -> bool {
    s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

/// Build an RFC 6455 HTTP/1.1 Upgrade client handshake request into `out`.
pub fn build_handshake_request(
    host: &str,
    path: &str,
    key: &str,
    out: &mut [u8],
) -> Result<usize, Rfc6455Error> {
    if host.is_empty()
        || key.is_empty()
        || contains_crlf_or_nul(host)
        || contains_crlf_or_nul(path)
        || contains_crlf_or_nul(key)
    {
        return Err(Rfc6455Error::InvalidArgument);
    }

    let req_path = if path.is_empty() { "/" } else { path };
    let req = format!(
        "GET {req_path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {key}\r\n\
         Sec-WebSocket-Version: 13\r\n\
         \r\n"
    );
    let bytes = req.as_bytes();
    if out.len() < bytes.len() {
        return Err(Rfc6455Error::BufferTooSmall);
    }
    out[..bytes.len()].copy_from_slice(bytes);
    Ok(bytes.len())
}

/// Encode a masked client-to-server RFC 6455 frame into `out`.
pub fn encode_client_frame(
    opcode: u8,
    fin: bool,
    payload: &[u8],
    mask_key: [u8; 4],
    out: &mut [u8],
) -> Result<usize, Rfc6455Error> {
    let op = Opcode::from_u8(opcode).ok_or(Rfc6455Error::InvalidOpcode(opcode))?;
    if op.is_control() {
        if !fin {
            return Err(Rfc6455Error::FragmentedControlFrame);
        }
        if payload.len() > MAX_CONTROL_FRAME_PAYLOAD_BYTES {
            return Err(Rfc6455Error::ControlPayloadTooLarge(payload.len()));
        }
    }
    if payload.len() > MAX_FRAME_PAYLOAD_BYTES {
        return Err(Rfc6455Error::PayloadTooLarge(payload.len() as u64));
    }

    let header_len: usize = if payload.len() < 126 {
        2 + 4
    } else if payload.len() <= u16::MAX as usize {
        4 + 4
    } else {
        10 + 4
    };
    let total_len = header_len
        .checked_add(payload.len())
        .ok_or(Rfc6455Error::LengthOverflow)?;
    if out.len() < total_len {
        return Err(Rfc6455Error::BufferTooSmall);
    }

    out[0] = (if fin { 0x80 } else { 0x00 }) | opcode;
    let mut offset = 2usize;
    if payload.len() < 126 {
        out[1] = 0x80 | (payload.len() as u8);
    } else if payload.len() <= u16::MAX as usize {
        out[1] = 0x80 | 126;
        out[2..4].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        offset = 4;
    } else {
        out[1] = 0x80 | 127;
        out[2..10].copy_from_slice(&(payload.len() as u64).to_be_bytes());
        offset = 10;
    }

    out[offset..offset + 4].copy_from_slice(&mask_key);
    offset += 4;

    for (i, &b) in payload.iter().enumerate() {
        out[offset + i] = b ^ mask_key[i & 3];
    }

    Ok(total_len)
}

/// Decoded server-to-client frame metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedFrameMeta {
    pub opcode: u8,
    pub fin: bool,
    pub payload_len: usize,
    pub bytes_consumed: usize,
}

/// Decode a single unmasked server-to-client RFC 6455 frame from `input`,
/// copying its payload into `out_payload`.
///
/// Returns `Ok(None)` when `input` does not yet contain a complete frame.
pub fn decode_server_frame(
    input: &[u8],
    out_payload: &mut [u8],
) -> Result<Option<DecodedFrameMeta>, Rfc6455Error> {
    if input.len() < 2 {
        return Ok(None);
    }

    let b1 = input[0];
    let fin = (b1 & 0x80) != 0;
    let rsv = b1 & 0x70;
    if rsv != 0 {
        return Err(Rfc6455Error::ReservedBitsSet(rsv));
    }

    let raw_opcode = b1 & 0x0F;
    let op = Opcode::from_u8(raw_opcode).ok_or(Rfc6455Error::InvalidOpcode(raw_opcode))?;

    let b2 = input[1];
    let masked = (b2 & 0x80) != 0;
    if masked {
        return Err(Rfc6455Error::MaskedServerFrame);
    }

    if op.is_control() && !fin {
        return Err(Rfc6455Error::FragmentedControlFrame);
    }

    let len_code = b2 & 0x7F;
    let (payload_len, header_len): (usize, usize) = match len_code {
        126 => {
            if input.len() < 4 {
                return Ok(None);
            }
            let len = u16::from_be_bytes([input[2], input[3]]) as usize;
            if len < 126 {
                return Err(Rfc6455Error::NonCanonicalLength);
            }
            (len, 4)
        }
        127 => {
            if input.len() < 10 {
                return Ok(None);
            }
            let mut len_bytes = [0u8; 8];
            len_bytes.copy_from_slice(&input[2..10]);
            let len_u64 = u64::from_be_bytes(len_bytes);
            if (len_u64 & (1u64 << 63)) != 0 {
                return Err(Rfc6455Error::PayloadTooLarge(len_u64));
            }
            if len_u64 < 65536 {
                return Err(Rfc6455Error::NonCanonicalLength);
            }
            if len_u64 > MAX_FRAME_PAYLOAD_BYTES as u64 {
                return Err(Rfc6455Error::PayloadTooLarge(len_u64));
            }
            (len_u64 as usize, 10)
        }
        n => (n as usize, 2),
    };

    if op.is_control() && payload_len > MAX_CONTROL_FRAME_PAYLOAD_BYTES {
        return Err(Rfc6455Error::ControlPayloadTooLarge(payload_len));
    }

    let total_len = header_len
        .checked_add(payload_len)
        .ok_or(Rfc6455Error::LengthOverflow)?;
    if input.len() < total_len {
        return Ok(None);
    }

    if out_payload.len() < payload_len {
        return Err(Rfc6455Error::BufferTooSmall);
    }

    if payload_len > 0 {
        out_payload[..payload_len].copy_from_slice(&input[header_len..total_len]);
    }

    Ok(Some(DecodedFrameMeta {
        opcode: raw_opcode,
        fin,
        payload_len,
        bytes_consumed: total_len,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        net_ws_build_handshake, net_ws_decode_frame, net_ws_encode_frame, net_ws_verify_accept,
    };

    fn encode_unmasked_server_frame(opcode: u8, fin: bool, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(10 + payload.len());
        out.push((if fin { 0x80 } else { 0x00 }) | opcode);
        if payload.len() < 126 {
            out.push(payload.len() as u8);
        } else if payload.len() <= u16::MAX as usize {
            out.push(126);
            out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            out.push(127);
            out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        out.extend_from_slice(payload);
        out
    }

    fn unmask_client_frame(encoded: &[u8]) -> (u8, bool, [u8; 4], Vec<u8>) {
        let b1 = encoded[0];
        let fin = (b1 & 0x80) != 0;
        let opcode = b1 & 0x0F;
        let b2 = encoded[1];
        assert_ne!(b2 & 0x80, 0, "client frame must be masked");
        let len_code = b2 & 0x7F;
        let (len, offset) = match len_code {
            126 => (u16::from_be_bytes([encoded[2], encoded[3]]) as usize, 4),
            127 => {
                let mut lb = [0u8; 8];
                lb.copy_from_slice(&encoded[2..10]);
                (u64::from_be_bytes(lb) as usize, 10)
            }
            n => (n as usize, 2),
        };
        let mut mask = [0u8; 4];
        mask.copy_from_slice(&encoded[offset..offset + 4]);
        let start = offset + 4;
        assert_eq!(encoded.len(), start + len);
        let payload = encoded[start..start + len]
            .iter()
            .enumerate()
            .map(|(i, &b)| b ^ mask[i & 3])
            .collect();
        (opcode, fin, mask, payload)
    }

    #[test]
    fn test_rfc6455_section_1_3_accept_vector() {
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        let expected = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
        assert_eq!(compute_accept_key(key), expected);
        assert_eq!(verify_accept_key(key, expected), Ok(true));
        assert_eq!(verify_accept_key(key, " s3pPLMBiTxaQ9kYGzzhZRbK+xOo= \r\n"), Ok(true));
        assert_eq!(verify_accept_key(key, "wrongacceptvalue="), Ok(false));
    }

    #[test]
    fn test_handshake_request_builder() {
        let mut buf = [0u8; 512];
        let n = build_handshake_request("server.example.com", "/chat", "dGhlIHNhbXBsZSBub25jZQ==", &mut buf)
            .expect("build handshake");
        let req = std::str::from_utf8(&buf[..n]).unwrap();
        assert!(req.starts_with("GET /chat HTTP/1.1\r\n"));
        assert!(req.contains("Host: server.example.com\r\n"));
        assert!(req.contains("Upgrade: websocket\r\n"));
        assert!(req.contains("Connection: Upgrade\r\n"));
        assert!(req.contains("Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"));
        assert!(req.contains("Sec-WebSocket-Version: 13\r\n"));
        assert!(req.ends_with("\r\n\r\n"));

        // CRLF injection rejected
        assert_eq!(
            build_handshake_request("evil.com\r\nX-Injected: 1", "/", "abc", &mut buf),
            Err(Rfc6455Error::InvalidArgument)
        );
        // Empty path defaults to "/"
        let n2 = build_handshake_request("example.com", "", "abc", &mut buf).unwrap();
        assert!(std::str::from_utf8(&buf[..n2]).unwrap().starts_with("GET / HTTP/1.1\r\n"));
    }

    #[test]
    fn test_masked_client_encode_roundtrip_all_length_tiers() {
        let mask = [0x37, 0xFA, 0x21, 0x3D];
        for len in [0usize, 1, 125, 126, 300, 65535, 65536, 70000] {
            let payload: Vec<u8> = (0..len).map(|i| (i & 0xFF) as u8).collect();
            let mut out = vec![0u8; len + 14];
            let written = encode_client_frame(0x2, true, &payload, mask, &mut out).unwrap();
            let (opcode, fin, decoded_mask, decoded_payload) = unmask_client_frame(&out[..written]);
            assert_eq!(opcode, 0x2);
            assert!(fin);
            assert_eq!(decoded_mask, mask);
            assert_eq!(decoded_payload, payload);
        }
    }

    #[test]
    fn test_server_decode_all_length_tiers_and_continuation() {
        for len in [0usize, 5, 125, 126, 1024, 65535, 65536, 70000] {
            let payload: Vec<u8> = (0..len).map(|i| ((i * 7) & 0xFF) as u8).collect();
            let encoded = encode_unmasked_server_frame(0x2, true, &payload);
            let mut out = vec![0u8; len];
            let meta = decode_server_frame(&encoded, &mut out).unwrap().unwrap();
            assert_eq!(meta.opcode, 0x2);
            assert!(meta.fin);
            assert_eq!(meta.payload_len, len);
            assert_eq!(meta.bytes_consumed, encoded.len());
            assert_eq!(out, payload);
        }

        // Fragmented text + continuation frame
        let f1 = encode_unmasked_server_frame(0x1, false, b"Hel");
        let f2 = encode_unmasked_server_frame(0x0, true, b"lo");
        let mut combined = Vec::new();
        combined.extend_from_slice(&f1);
        combined.extend_from_slice(&f2);

        let mut out = [0u8; 32];
        let m1 = decode_server_frame(&combined, &mut out).unwrap().unwrap();
        assert_eq!((m1.opcode, m1.fin, m1.payload_len), (0x1, false, 3));
        assert_eq!(&out[..m1.payload_len], b"Hel");

        let m2 = decode_server_frame(&combined[m1.bytes_consumed..], &mut out)
            .unwrap()
            .unwrap();
        assert_eq!((m2.opcode, m2.fin, m2.payload_len), (0x0, true, 2));
        assert_eq!(&out[..m2.payload_len], b"lo");
    }

    #[test]
    fn test_control_frames_ping_pong_close() {
        let mut out = [0u8; 128];
        for (opcode, data) in [(0x9u8, b"ping-data".as_slice()), (0xA, b"pong-data".as_slice()), (0x8, b"\x03\xe8bye".as_slice())] {
            let encoded = encode_unmasked_server_frame(opcode, true, data);
            let meta = decode_server_frame(&encoded, &mut out).unwrap().unwrap();
            assert_eq!(meta.opcode, opcode);
            assert!(meta.fin);
            assert_eq!(&out[..meta.payload_len], data);
        }
    }

    #[test]
    fn test_incomplete_frame_returns_none() {
        let encoded = encode_unmasked_server_frame(0x1, true, b"hello world");
        let mut out = [0u8; 64];
        for cut in 0..encoded.len() {
            assert_eq!(decode_server_frame(&encoded[..cut], &mut out), Ok(None));
        }
        // 16-bit extended length header incomplete
        let ext16 = encode_unmasked_server_frame(0x2, true, &vec![1u8; 200]);
        assert_eq!(decode_server_frame(&ext16[..3], &mut out), Ok(None));
        // 64-bit extended length header incomplete
        let ext64 = encode_unmasked_server_frame(0x2, true, &vec![1u8; 70000]);
        assert_eq!(decode_server_frame(&ext64[..9], &mut out), Ok(None));
    }

    #[test]
    fn test_protocol_validation_errors() {
        let mut out = [0u8; 256];
        // Invalid opcode 0x3
        assert_eq!(decode_server_frame(&[0x83, 0x00], &mut out), Err(Rfc6455Error::InvalidOpcode(0x3)));
        // RSV1 set
        assert_eq!(decode_server_frame(&[0xC1, 0x00], &mut out), Err(Rfc6455Error::ReservedBitsSet(0x40)));
        // RSV2 set
        assert_eq!(decode_server_frame(&[0xA1, 0x00], &mut out), Err(Rfc6455Error::ReservedBitsSet(0x20)));
        // RSV3 set
        assert_eq!(decode_server_frame(&[0x91, 0x00], &mut out), Err(Rfc6455Error::ReservedBitsSet(0x10)));
        // Masked server frame
        assert_eq!(decode_server_frame(&[0x81, 0x80, 1, 2, 3, 4], &mut out), Err(Rfc6455Error::MaskedServerFrame));
        // Fragmented control frame (ping with FIN=0)
        assert_eq!(decode_server_frame(&[0x09, 0x00], &mut out), Err(Rfc6455Error::FragmentedControlFrame));
        // Oversized control frame (ping with len=126)
        assert_eq!(
            decode_server_frame(&[0x89, 126, 0x00, 126], &mut out),
            Err(Rfc6455Error::ControlPayloadTooLarge(126))
        );
        // Non-canonical 16-bit length encoding (< 126)
        assert_eq!(
            decode_server_frame(&[0x82, 126, 0x00, 125], &mut out),
            Err(Rfc6455Error::NonCanonicalLength)
        );
        // Non-canonical 64-bit length encoding (< 65536)
        let mut non_canon_64 = [0u8; 10];
        non_canon_64[0] = 0x82;
        non_canon_64[1] = 127;
        non_canon_64[2..10].copy_from_slice(&65535u64.to_be_bytes());
        assert_eq!(
            decode_server_frame(&non_canon_64, &mut out),
            Err(Rfc6455Error::NonCanonicalLength)
        );
        // Encoder rejects fragmented control frame and oversized control payload
        let mask = [1, 2, 3, 4];
        assert_eq!(
            encode_client_frame(0x9, false, b"hi", mask, &mut out),
            Err(Rfc6455Error::FragmentedControlFrame)
        );
        assert_eq!(
            encode_client_frame(0x9, true, &[0u8; 126], mask, &mut out),
            Err(Rfc6455Error::ControlPayloadTooLarge(126))
        );
        assert_eq!(
            encode_client_frame(0x5, true, b"x", mask, &mut out),
            Err(Rfc6455Error::InvalidOpcode(0x5))
        );
    }

    #[test]
    fn test_c_abi_roundtrip_and_null_rejection() {
        // Null rejection
        assert!(net_ws_build_handshake(std::ptr::null(), 0, std::ptr::null(), 0, std::ptr::null(), 0, std::ptr::null_mut(), 0) < 0);
        assert!(net_ws_verify_accept(std::ptr::null(), 0, std::ptr::null(), 0) < 0);
        assert!(net_ws_encode_frame(0x1, 1, std::ptr::null(), 0, std::ptr::null(), std::ptr::null_mut(), 0) < 0);
        assert!(net_ws_decode_frame(std::ptr::null(), 0, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), 0, std::ptr::null_mut()) < 0);

        // Handshake + verify accept via C ABI
        let host = b"example.com";
        let path = b"/socket";
        let key = b"dGhlIHNhbXBsZSBub25jZQ==";
        let accept = b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
        let mut hs_buf = [0u8; 512];
        let hs_len = net_ws_build_handshake(
            host.as_ptr(),
            host.len(),
            path.as_ptr(),
            path.len(),
            key.as_ptr(),
            key.len(),
            hs_buf.as_mut_ptr(),
            hs_buf.len(),
        );
        assert!(hs_len > 0);
        let hs = std::str::from_utf8(&hs_buf[..hs_len as usize]).unwrap();
        assert!(hs.starts_with("GET /socket HTTP/1.1\r\n"));
        assert_eq!(net_ws_verify_accept(key.as_ptr(), key.len(), accept.as_ptr(), accept.len()), 1);
        assert_eq!(net_ws_verify_accept(key.as_ptr(), key.len(), b"bad=".as_ptr(), 4), 0);

        // Encode masked client frame via C ABI
        let msg = b"hello zawra";
        let mask = [0xAA, 0xBB, 0xCC, 0xDD];
        let mut enc = [0u8; 64];
        let enc_len = net_ws_encode_frame(
            0x1,
            1,
            msg.as_ptr(),
            msg.len(),
            mask.as_ptr(),
            enc.as_mut_ptr(),
            enc.len(),
        );
        assert_eq!(enc_len as usize, 2 + 4 + msg.len());
        let (op, fin, m, payload) = unmask_client_frame(&enc[..enc_len as usize]);
        assert_eq!((op, fin, m), (0x1, true, mask));
        assert_eq!(payload.as_slice(), msg);

        // Decode unmasked server frame via C ABI
        let server_frame = encode_unmasked_server_frame(0x1, true, msg);
        let mut out_op = 0u8;
        let mut out_fin = 0u8;
        let mut out_payload = [0u8; 64];
        let mut out_len = 0usize;

        // Incomplete returns 0
        assert_eq!(
            net_ws_decode_frame(
                server_frame.as_ptr(),
                server_frame.len() - 1,
                &mut out_op,
                &mut out_fin,
                out_payload.as_mut_ptr(),
                out_payload.len(),
                &mut out_len,
            ),
            0
        );

        let consumed = net_ws_decode_frame(
            server_frame.as_ptr(),
            server_frame.len(),
            &mut out_op,
            &mut out_fin,
            out_payload.as_mut_ptr(),
            out_payload.len(),
            &mut out_len,
        );
        assert_eq!(consumed as usize, server_frame.len());
        assert_eq!(out_op, 0x1);
        assert_eq!(out_fin, 1);
        assert_eq!(out_len, msg.len());
        assert_eq!(&out_payload[..out_len], msg);

        // Masked client frame rejected by server decoder C ABI
        assert!(
            net_ws_decode_frame(
                enc.as_ptr(),
                enc_len as usize,
                &mut out_op,
                &mut out_fin,
                out_payload.as_mut_ptr(),
                out_payload.len(),
                &mut out_len,
            ) < 0
        );
    }
}
