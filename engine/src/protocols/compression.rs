//! Compression Stream Decoders (Rust FFI backing for z_compression)
//!
//! Exposes stateful streaming Brotli and Zstd decoders via C ABI symbols that
//! the Zig `z_compression` module calls into. This file is compiled into
//! `liblean_net.a` so the Zig side can `extern fn` the symbols without
//! any extra linker flags.

use std::ffi::{c_int, c_uchar, c_void};
use std::io::{self, ErrorKind, Read, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use brotli::Decompressor as BrotliReader;
use zstd::stream::Decoder as ZstdReaderInner;

struct BrotliDecoderState {
    decoder: brotli::DecompressorWriter<Vec<u8>>,
    pending_offset: usize,
    fed_any_bytes: bool,
    total_out: u64,
    failed: bool,
}

/// Maximum total decoded bytes allowed from a single zstd stream (64 MiB).
const ZSTD_MAX_DECODED_BYTES: u64 = 64 * 1024 * 1024;
/// Decoded byte threshold after which the expansion ratio guard is enforced (1 MiB).
const ZSTD_RATIO_CHECK_THRESHOLD: u64 = 1024 * 1024;
/// Maximum allowed output-to-input expansion ratio once past `ZSTD_RATIO_CHECK_THRESHOLD`.
const ZSTD_MAX_EXPANSION_RATIO: u64 = 100;
/// Maximum number of stacked (non-identity) Content-Encoding layers allowed in a pipeline.
pub const MAX_ENCODING_CHAIN_DEPTH: usize = 5;

struct ZstdDecoderState {
    stream: RawZstdStream,
    /// Unconsumed compressed input retained between FFI calls when `out_buf` fills up.
    pending_input: Vec<u8>,
    pending_input_offset: usize,
}

/// Shared raw-zstd streaming state used by both the C FFI decoder
/// (`ZstdDecoderState`) and the Rust `StreamDecompressor` (used by h2/h3).
///
/// Tracks frame completion so a truncated frame is detected on finish
/// instead of being silently accepted, enforces output/expansion decompression
/// bomb guards, and latches `failed` on any decode/reinit/guard error so later
/// feed/finish calls keep failing (sticky failure) instead of a later
/// `finish()` reporting success.
struct RawZstdStream {
    decoder: zstd::stream::raw::Decoder<'static>,
    fed_any_bytes: bool,
    finished_frame: bool,
    failed: bool,
    total_in: u64,
    total_out: u64,
    max_decoded_bytes: u64,
    ratio_check_threshold: u64,
    max_expansion_ratio: u64,
}

/// Error from `RawZstdStream`: `code` is the FFI return code
/// (-2 decode/reinit/limit, -3 drain/flush) and `error` is the underlying
/// io error for the Rust streaming wrapper.
struct RawZstdFeedError {
    code: c_int,
    error: io::Error,
}

impl RawZstdStream {
    fn new() -> Option<Self> {
        Self::with_limits(
            ZSTD_MAX_DECODED_BYTES,
            ZSTD_RATIO_CHECK_THRESHOLD,
            ZSTD_MAX_EXPANSION_RATIO,
        )
    }

    fn with_limits(
        max_decoded_bytes: u64,
        ratio_check_threshold: u64,
        max_expansion_ratio: u64,
    ) -> Option<Self> {
        zstd::stream::raw::Decoder::new().ok().map(|decoder| Self {
            decoder,
            fed_any_bytes: false,
            finished_frame: false,
            failed: false,
            total_in: 0,
            total_out: 0,
            max_decoded_bytes,
            ratio_check_threshold,
            max_expansion_ratio,
        })
    }

    fn record_progress(&mut self, consumed: usize, produced: usize) -> Result<(), RawZstdFeedError> {
        self.total_in = self.total_in.saturating_add(consumed as u64);
        self.total_out = self.total_out.saturating_add(produced as u64);
        if self.total_out > self.max_decoded_bytes {
            self.failed = true;
            return Err(RawZstdFeedError {
                code: -2,
                error: io::Error::new(
                    ErrorKind::InvalidData,
                    "zstd decompressed output exceeded maximum limit",
                ),
            });
        }
        if self.total_out > self.ratio_check_threshold
            && self.total_out > self.total_in.max(1).saturating_mul(self.max_expansion_ratio)
        {
            self.failed = true;
            return Err(RawZstdFeedError {
                code: -2,
                error: io::Error::new(
                    ErrorKind::InvalidData,
                    "zstd decompression expansion ratio exceeded limit",
                ),
            });
        }
        Ok(())
    }

    /// Stream decoded output directly into `on_output` in bounded 32 KiB chunks
    /// without buffering the entire decompressed frame in memory.
    #[cfg_attr(not(test), allow(dead_code))]
    fn feed_streaming<F: FnMut(&[u8])>(
        &mut self,
        input: &[u8],
        mut on_output: F,
    ) -> Result<(), RawZstdFeedError> {
        self.feed_streaming_fallible(input, |chunk| {
            on_output(chunk);
            Ok(())
        })
    }

    /// Stream decoded output into a fallible sink, aborting immediately if the
    /// downstream sink returns an error.
    fn feed_streaming_fallible<F: FnMut(&[u8]) -> Result<(), String>>(
        &mut self,
        input: &[u8],
        mut on_output: F,
    ) -> Result<(), RawZstdFeedError> {
        use zstd::stream::raw::{InBuffer, Operation, OutBuffer};

        if self.failed {
            return Err(RawZstdFeedError {
                code: -2,
                error: io::Error::new(ErrorKind::InvalidData, "zstd decoder in failed state"),
            });
        }
        if input.is_empty() {
            return Ok(());
        }

        self.fed_any_bytes = true;
        let mut src = InBuffer::around(input);
        let mut chunk_buf = [0u8; 32 * 1024];
        while src.pos < src.src.len() {
            if self.finished_frame {
                if let Err(e) = self.decoder.reinit() {
                    self.failed = true;
                    return Err(RawZstdFeedError { code: -2, error: e });
                }
                self.finished_frame = false;
            }
            let prev_in = src.pos;
            let mut dst = OutBuffer::around(&mut chunk_buf[..]);
            let hint = match self.decoder.run(&mut src, &mut dst) {
                Ok(h) => h,
                Err(e) => {
                    self.failed = true;
                    return Err(RawZstdFeedError { code: -2, error: e });
                }
            };
            let consumed = src.pos - prev_in;
            let produced = dst.as_slice().len();
            self.record_progress(consumed, produced)?;
            if produced > 0 {
                if let Err(e) = on_output(dst.as_slice()) {
                    self.failed = true;
                    return Err(RawZstdFeedError {
                        code: -2,
                        error: io::Error::new(ErrorKind::InvalidData, e),
                    });
                }
            }
            if hint == 0 {
                self.finished_frame = true;
            }
            if consumed == 0 && produced == 0 && hint != 0 {
                self.failed = true;
                return Err(RawZstdFeedError {
                    code: -2,
                    error: io::Error::new(
                        ErrorKind::InvalidData,
                        "zstd streaming decoder made no progress",
                    ),
                });
            }
        }
        while !self.finished_frame {
            let mut empty_src = InBuffer::around(&[]);
            let mut dst = OutBuffer::around(&mut chunk_buf[..]);
            let hint = match self.decoder.run(&mut empty_src, &mut dst) {
                Ok(h) => h,
                Err(e) => {
                    self.failed = true;
                    return Err(RawZstdFeedError { code: -3, error: e });
                }
            };
            let produced = dst.as_slice().len();
            self.record_progress(0, produced)?;
            if produced > 0 {
                if let Err(e) = on_output(dst.as_slice()) {
                    self.failed = true;
                    return Err(RawZstdFeedError {
                        code: -2,
                        error: io::Error::new(ErrorKind::InvalidData, e),
                    });
                }
            }
            if hint == 0 {
                self.finished_frame = true;
                break;
            }
            if produced == 0 {
                break;
            }
        }
        Ok(())
    }

    /// Decode directly into the caller-provided `out_slice`, returning
    /// `(input_bytes_consumed, output_bytes_produced)`.
    fn decode_into(
        &mut self,
        input: &[u8],
        out_slice: &mut [u8],
    ) -> Result<(usize, usize), RawZstdFeedError> {
        use zstd::stream::raw::{InBuffer, Operation, OutBuffer};

        if self.failed {
            return Err(RawZstdFeedError {
                code: -2,
                error: io::Error::new(ErrorKind::InvalidData, "zstd decoder in failed state"),
            });
        }
        if !input.is_empty() {
            self.fed_any_bytes = true;
        }
        if out_slice.is_empty() {
            return Ok((0, 0));
        }

        let mut src = InBuffer::around(input);
        let mut out_pos = 0usize;

        while src.pos < src.src.len() && out_pos < out_slice.len() {
            if self.finished_frame {
                if let Err(e) = self.decoder.reinit() {
                    self.failed = true;
                    return Err(RawZstdFeedError { code: -2, error: e });
                }
                self.finished_frame = false;
            }
            let prev_in = src.pos;
            let mut dst = OutBuffer::around(&mut out_slice[out_pos..]);
            let hint = match self.decoder.run(&mut src, &mut dst) {
                Ok(h) => h,
                Err(e) => {
                    self.failed = true;
                    return Err(RawZstdFeedError { code: -2, error: e });
                }
            };
            let consumed = src.pos - prev_in;
            let produced = dst.as_slice().len();
            self.record_progress(consumed, produced)?;
            out_pos += produced;
            if hint == 0 {
                self.finished_frame = true;
            }
            if consumed == 0 && produced == 0 && hint != 0 {
                self.failed = true;
                return Err(RawZstdFeedError {
                    code: -2,
                    error: io::Error::new(
                        ErrorKind::InvalidData,
                        "zstd streaming decoder made no progress",
                    ),
                });
            }
        }

        while !self.finished_frame && out_pos < out_slice.len() && self.fed_any_bytes {
            let mut empty_src = InBuffer::around(&[]);
            let mut dst = OutBuffer::around(&mut out_slice[out_pos..]);
            let hint = match self.decoder.run(&mut empty_src, &mut dst) {
                Ok(h) => h,
                Err(e) => {
                    self.failed = true;
                    return Err(RawZstdFeedError { code: -3, error: e });
                }
            };
            let produced = dst.as_slice().len();
            self.record_progress(0, produced)?;
            out_pos += produced;
            if hint == 0 {
                self.finished_frame = true;
                break;
            }
            if produced == 0 {
                break;
            }
        }

        Ok((src.pos, out_pos))
    }

    fn finish(&self) -> Result<(), io::Error> {
        if self.failed {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "zstd decoder in failed state",
            ));
        }
        if !self.fed_any_bytes {
            return Ok(());
        }
        if !self.finished_frame {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "truncated zstd frame",
            ));
        }
        Ok(())
    }
}

fn drain_buffered_output(buf: &mut Vec<u8>, pending_offset: &mut usize, out_slice: &mut [u8]) -> usize {
    let available = buf.len().saturating_sub(*pending_offset);
    if available == 0 || out_slice.is_empty() {
        return 0;
    }
    let to_copy = available.min(out_slice.len());
    out_slice[..to_copy].copy_from_slice(&buf[*pending_offset..*pending_offset + to_copy]);
    *pending_offset += to_copy;
    if *pending_offset >= buf.len() {
        buf.clear();
        *pending_offset = 0;
    }
    to_copy
}

// ----- Brotli ---------------------------------------------------------------

#[no_mangle]
pub extern "C" fn znet_brotli_decoder_new() -> *mut c_void {
    Box::into_raw(Box::new(BrotliDecoderState {
        decoder: brotli::DecompressorWriter::new(Vec::new(), 4096),
        pending_offset: 0,
        fed_any_bytes: false,
        total_out: 0,
        failed: false,
    })) as *mut c_void
}

#[no_mangle]
pub extern "C" fn znet_brotli_decoder_feed(
    handle: *mut c_void,
    input: *const c_uchar,
    input_len: usize,
    out_buf: *mut c_uchar,
    out_cap: usize,
    out_produced: *mut usize,
) -> c_int {
    if handle.is_null() || (input.is_null() && input_len > 0) || out_buf.is_null() || out_produced.is_null() {
        return -1;
    }
    unsafe {
        let state = &mut *(handle as *mut BrotliDecoderState);
        *out_produced = 0;
        if state.failed {
            return -2;
        }
        let in_slice = if input_len > 0 {
            std::slice::from_raw_parts(input, input_len)
        } else {
            &[]
        };
        let out_slice = std::slice::from_raw_parts_mut(out_buf, out_cap);

        if !in_slice.is_empty() {
            state.fed_any_bytes = true;
            let prev_len = state.decoder.get_ref().len();
            if state.decoder.write_all(in_slice).is_err() {
                state.failed = true;
                state.decoder.get_mut().clear();
                state.pending_offset = 0;
                return -2;
            }
            let new_len = state.decoder.get_ref().len();
            state.total_out = state
                .total_out
                .saturating_add(new_len.saturating_sub(prev_len) as u64);
            if state.total_out > ZSTD_MAX_DECODED_BYTES {
                state.failed = true;
                state.decoder.get_mut().clear();
                state.pending_offset = 0;
                return -2;
            }
        }

        let produced = drain_buffered_output(
            state.decoder.get_mut(),
            &mut state.pending_offset,
            out_slice,
        );
        *out_produced = produced;
        0
    }
}

#[no_mangle]
pub extern "C" fn znet_brotli_decoder_finish(handle: *mut c_void) -> c_int {
    if handle.is_null() {
        return -1;
    }
    unsafe {
        let state = &mut *(handle as *mut BrotliDecoderState);
        if state.failed {
            return -2;
        }
        if !state.fed_any_bytes {
            return 0;
        }
        let prev_len = state.decoder.get_ref().len();
        if state.decoder.flush().is_err() {
            state.failed = true;
            return -2;
        }
        if state.decoder.close().is_err() {
            state.failed = true;
            return -2;
        }
        let new_len = state.decoder.get_ref().len();
        state.total_out = state
            .total_out
            .saturating_add(new_len.saturating_sub(prev_len) as u64);
        if state.total_out > ZSTD_MAX_DECODED_BYTES {
            state.failed = true;
            state.decoder.get_mut().clear();
            state.pending_offset = 0;
            return -2;
        }
        0
    }
}

#[no_mangle]
pub extern "C" fn znet_brotli_decoder_free(handle: *mut c_void) {
    if !handle.is_null() {
        unsafe {
            let _ = Box::from_raw(handle as *mut BrotliDecoderState);
        }
    }
}

// ----- Zstd -----------------------------------------------------------------

#[no_mangle]
pub extern "C" fn znet_zstd_decoder_new() -> *mut c_void {
    match RawZstdStream::new() {
        Some(stream) => Box::into_raw(Box::new(ZstdDecoderState {
            stream,
            pending_input: Vec::new(),
            pending_input_offset: 0,
        })) as *mut c_void,
        None => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "C" fn znet_zstd_decoder_feed(
    handle: *mut c_void,
    input: *const c_uchar,
    input_len: usize,
    out_buf: *mut c_uchar,
    out_cap: usize,
    out_produced: *mut usize,
) -> c_int {
    // Callers may read *out_produced unconditionally after a call, so
    // zero it upfront: every error return below leaves it at 0.
    if out_produced.is_null() {
        return -1;
    }
    unsafe {
        *out_produced = 0;
    }
    if handle.is_null() || (input.is_null() && input_len > 0) || out_buf.is_null() {
        return -1;
    }
    unsafe {
        let state = &mut *(handle as *mut ZstdDecoderState);
        let in_slice = if input_len > 0 {
            std::slice::from_raw_parts(input, input_len)
        } else {
            &[]
        };
        let out_slice = std::slice::from_raw_parts_mut(out_buf, out_cap);

        // Sticky failure (including reinit and bomb-guard errors) is latched
        // in RawZstdStream; a failed state keeps returning an error here
        // and in finish() instead of reporting success.
        let result = if state.pending_input_offset < state.pending_input.len() {
            if !in_slice.is_empty() {
                if state.pending_input_offset > 0 {
                    state.pending_input.drain(..state.pending_input_offset);
                    state.pending_input_offset = 0;
                }
                state.pending_input.extend_from_slice(in_slice);
            }
            let res = state.stream.decode_into(
                &state.pending_input[state.pending_input_offset..],
                out_slice,
            );
            if let Ok((consumed, _)) = res {
                state.pending_input_offset += consumed;
                if state.pending_input_offset >= state.pending_input.len() {
                    state.pending_input.clear();
                    state.pending_input_offset = 0;
                }
            }
            res
        } else {
            let res = state.stream.decode_into(in_slice, out_slice);
            if let Ok((consumed, _)) = res {
                if consumed < in_slice.len() {
                    state.pending_input.extend_from_slice(&in_slice[consumed..]);
                    state.pending_input_offset = 0;
                }
            }
            res
        };

        match result {
            Ok((_, produced)) => {
                *out_produced = produced;
                0
            }
            Err(e) => {
                state.pending_input.clear();
                state.pending_input_offset = 0;
                *out_produced = 0;
                e.code
            }
        }
    }
}

#[no_mangle]
pub extern "C" fn znet_zstd_decoder_finish(handle: *mut c_void) -> c_int {
    if handle.is_null() {
        return -1;
    }
    unsafe {
        let state = &mut *(handle as *mut ZstdDecoderState);
        // Failed (sticky), never-fed, truncated, unconsumed input, and complete
        // frames are all distinguished here and in RawZstdStream::finish.
        if state.pending_input_offset < state.pending_input.len()
            || state.stream.finish().is_err()
        {
            return -2;
        }
        0
    }
}

#[no_mangle]
pub extern "C" fn znet_zstd_decoder_free(handle: *mut c_void) {
    if !handle.is_null() {
        unsafe {
            let _ = Box::from_raw(handle as *mut ZstdDecoderState);
        }
    }
}

// ----- Gzip / Deflate -------------------------------------------------------

use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};

#[no_mangle]
pub extern "C" fn znet_gzip_decompress(
    input: *const c_uchar,
    input_len: usize,
    out_buf: *mut c_uchar,
    out_cap: usize,
    out_produced: *mut usize,
) -> c_int {
    if input.is_null() || out_buf.is_null() || out_produced.is_null() {
        return -1;
    }
    unsafe {
        let in_slice = std::slice::from_raw_parts(input, input_len);
        let out_slice = std::slice::from_raw_parts_mut(out_buf, out_cap);
        let mut gz = GzDecoder::new(in_slice);
        match gz.read(out_slice) {
            Ok(n) => {
                *out_produced = n;
                0
            }
            Err(_) => -2,
        }
    }
}

/// Collect every `Content-Encoding` header value from a header list, in
/// wire order. Callers must use this (instead of `find` on the first
/// header) so chained encodings sent as multiple headers are not lost.
pub fn content_encoding_header_values<'a>(headers: &'a [(String, String)]) -> Vec<&'a str> {
    headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
        .map(|(_, v)| v.as_str())
        .collect()
}

/// Parse `Content-Encoding` header values into a normalized token list in
/// listed order: each value is split on `,`, trimmed, lowercased, and
/// empty tokens are dropped. Example: `["deflate", "gzip, br"]` parses to
/// `["deflate", "gzip", "br"]` (deflate applied first, br last/outermost).
pub fn parse_content_encoding_list<'a>(values: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut tokens = Vec::new();
    for value in values {
        for token in value.split(',') {
            let token = token.trim().to_ascii_lowercase();
            if !token.is_empty() {
                tokens.push(token);
            }
        }
    }
    tokens
}

/// Helper function to decompress bytes based on Content-Encoding header.
///
/// `encoding` may be a comma-separated list (`"deflate, gzip"`): tokens
/// are decoded in reverse order of listing, because the last-listed
/// encoding was applied last (outermost) and must be removed first.
pub fn decompress_payload(encoding: &str, data: &[u8]) -> Result<Vec<u8>, String> {
    decompress_payload_for_values(&[encoding], data)
}

/// Decompress bytes encoded with all given `Content-Encoding` header
/// values (each may itself be comma-separated), in reverse listing order.
pub fn decompress_payload_for_values(values: &[&str], data: &[u8]) -> Result<Vec<u8>, String> {
    let listed = parse_content_encoding_list(values.iter().copied());
    let non_identity_depth = listed
        .iter()
        .filter(|t| !matches!(t.as_str(), "identity" | ""))
        .count();
    if non_identity_depth > MAX_ENCODING_CHAIN_DEPTH {
        return Err(format!(
            "Content-Encoding chain depth {} exceeds maximum of {}",
            non_identity_depth, MAX_ENCODING_CHAIN_DEPTH
        ));
    }
    if listed.is_empty() {
        return Ok(data.to_vec());
    }
    let mut current = data.to_vec();
    for token in listed.iter().rev() {
        current = decompress_one(token, &current)?;
    }
    Ok(current)
}

fn decompress_one(encoding: &str, data: &[u8]) -> Result<Vec<u8>, String> {
    let limit = ZSTD_MAX_DECODED_BYTES;
    let mut out = Vec::new();
    match encoding {
        "gzip" | "x-gzip" => {
            let decoder = GzDecoder::new(data);
            decoder
                .take(limit + 1)
                .read_to_end(&mut out)
                .map_err(|e| format!("Gzip decode error: {}", e))?;
        }
        "deflate" => {
            // `Content-Encoding: deflate` is nominally RFC 1950 (zlib-wrapped),
            // but many servers send raw RFC 1951 deflate (wbits = -15).
            // Detect the wrapper from the first two bytes; empty input keeps
            // the historical zlib path (a no-op decode either way).
            if data.len() < 2 || is_valid_zlib_header(&data[..2]) {
                let decoder = ZlibDecoder::new(data);
                decoder
                    .take(limit + 1)
                    .read_to_end(&mut out)
                    .map_err(|e| format!("Deflate decode error: {}", e))?;
            } else {
                let decoder = DeflateDecoder::new(data);
                decoder
                    .take(limit + 1)
                    .read_to_end(&mut out)
                    .map_err(|e| format!("Deflate decode error: {}", e))?;
            }
        }
        "br" => {
            let decoder = BrotliReader::new(data, 4096);
            decoder
                .take(limit + 1)
                .read_to_end(&mut out)
                .map_err(|e| format!("Brotli decode error: {}", e))?;
        }
        "zstd" => {
            let decoder = ZstdReaderInner::new(data).map_err(|e| format!("Zstd init error: {}", e))?;
            decoder
                .take(limit + 1)
                .read_to_end(&mut out)
                .map_err(|e| format!("Zstd decode error: {}", e))?;
        }
        "identity" | "" => {
            if data.len() as u64 > limit {
                return Err(format!(
                    "Decompressed output exceeded maximum limit of {} bytes",
                    limit
                ));
            }
            out.extend_from_slice(data);
        }
        unknown => {
            return Err(format!("Unsupported content encoding: {}", unknown));
        }
    }
    if out.len() as u64 > limit {
        return Err(format!(
            "Decompressed output exceeded maximum limit of {} bytes",
            limit
        ));
    }
    Ok(out)
}

/// Maximum total decoded bytes allowed from a single zlib/deflate stream (64 MiB).
const ZLIB_MAX_DECODED_BYTES: u64 = ZSTD_MAX_DECODED_BYTES;
/// Decoded byte threshold after which the expansion ratio guard is enforced (1 MiB).
const ZLIB_RATIO_CHECK_THRESHOLD: u64 = ZSTD_RATIO_CHECK_THRESHOLD;
/// Maximum allowed output-to-input expansion ratio once past `ZLIB_RATIO_CHECK_THRESHOLD`.
const ZLIB_MAX_EXPANSION_RATIO: u64 = ZSTD_MAX_EXPANSION_RATIO;

/// Returns true when `header` (the first two stream bytes) is a valid
/// RFC 1950 zlib header: CMF's low nibble CM == 8 (deflate) and the
/// 16-bit CMF/FLG check value divisible by 31. A set FDICT bit still
/// counts as a zlib header here; the zlib decoder itself then errors
/// appropriately when it tries to read the preset dictionary.
fn is_valid_zlib_header(header: &[u8]) -> bool {
    if header.len() < 2 {
        return false;
    }
    let cmf = header[0];
    let flg = header[1];
    (cmf & 0x0F) == 8 && (cmf >> 4) <= 7 && (((cmf as u16) << 8) | flg as u16) % 31 == 0
}

/// Stateful streaming `Content-Encoding: deflate` decoder around
/// `flate2::Decompress`.
///
/// The wire format is detected from the first two bytes: a valid zlib
/// header (see [`is_valid_zlib_header`]) selects RFC 1950 zlib-wrapped
/// mode (`Decompress::new(true)`); anything else is treated as raw
/// RFC 1951 deflate (`Decompress::new(false)`, wbits = -15), which many
/// servers send despite the nominal RFC 1950 definition of `deflate`.
///
/// Unlike `flate2::write::ZlibDecoder`, this tracks `flate2::Status::StreamEnd`
/// so truncated or mid-stream corrupted streams fail on `feed()`/`finish()`
/// instead of silently returning `Ok` with partial data, streams output in
/// bounded 32 KiB chunks, enforces output/expansion decompression bomb guards,
/// rejects trailing bytes after stream end, and latches `failed` on error
/// (sticky failure).
///
/// The `Decompress` object is created lazily on the first `feed()` that
/// brings the total to at least 2 bytes; a lone first byte is buffered in
/// `pending_header` until the second byte arrives or `finish()` rejects
/// it as truncated.
struct StreamingZlibDecoder {
    decompress: Option<flate2::Decompress>,
    pending_header: Vec<u8>,
    fed_any_bytes: bool,
    reached_stream_end: bool,
    failed: bool,
    total_in: u64,
    total_out: u64,
    max_decoded_bytes: u64,
    ratio_check_threshold: u64,
    max_expansion_ratio: u64,
}

impl StreamingZlibDecoder {
    fn new() -> Self {
        Self::with_limits(
            ZLIB_MAX_DECODED_BYTES,
            ZLIB_RATIO_CHECK_THRESHOLD,
            ZLIB_MAX_EXPANSION_RATIO,
        )
    }

    fn with_limits(
        max_decoded_bytes: u64,
        ratio_check_threshold: u64,
        max_expansion_ratio: u64,
    ) -> Self {
        Self {
            decompress: None,
            pending_header: Vec::new(),
            fed_any_bytes: false,
            reached_stream_end: false,
            failed: false,
            total_in: 0,
            total_out: 0,
            max_decoded_bytes,
            ratio_check_threshold,
            max_expansion_ratio,
        }
    }

    fn record_progress(&mut self, consumed: usize, produced: usize) -> Result<(), String> {
        self.total_in = self.total_in.saturating_add(consumed as u64);
        self.total_out = self.total_out.saturating_add(produced as u64);
        if self.total_out > self.max_decoded_bytes {
            self.failed = true;
            return Err(
                "Deflate streaming decompression error: decompressed output exceeded maximum limit"
                    .to_string(),
            );
        }
        if self.total_out > self.ratio_check_threshold
            && self.total_out > self.total_in.max(1).saturating_mul(self.max_expansion_ratio)
        {
            self.failed = true;
            return Err(
                "Deflate streaming decompression error: decompression expansion ratio exceeded limit"
                    .to_string(),
            );
        }
        Ok(())
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn feed<F: FnMut(&[u8])>(&mut self, input: &[u8], mut on_output: F) -> Result<(), String> {
        self.feed_fallible(input, |chunk| {
            on_output(chunk);
            Ok(())
        })
    }

    fn feed_fallible<F: FnMut(&[u8]) -> Result<(), String>>(
        &mut self,
        input: &[u8],
        mut on_output: F,
    ) -> Result<(), String> {
        if self.failed {
            return Err("Deflate streaming decompression error: decoder in failed state".to_string());
        }
        if input.is_empty() {
            return Ok(());
        }
        if self.reached_stream_end {
            self.failed = true;
            return Err("trailing bytes after zlib stream end".to_string());
        }
        self.fed_any_bytes = true;

        // Lazily create the decompressor once at least 2 bytes are
        // available to detect zlib-wrapped vs raw deflate (see
        // `is_valid_zlib_header`). A lone first byte stays buffered in
        // `pending_header` with no output and no progress recorded;
        // `finish()` rejects it as truncated. Once detected, the buffered
        // bytes are fed through the decompressor like any other input.
        let owned_pending: Vec<u8>;
        let input_slice: &[u8] = if self.decompress.is_none() {
            self.pending_header.extend_from_slice(input);
            if self.pending_header.len() < 2 {
                return Ok(());
            }
            let zlib_wrapped = is_valid_zlib_header(&self.pending_header[..2]);
            self.decompress = Some(flate2::Decompress::new(zlib_wrapped));
            owned_pending = std::mem::take(&mut self.pending_header);
            &owned_pending
        } else {
            owned_pending = Vec::new();
            input
        };

        let mut offset = 0usize;
        let mut chunk_buf = [0u8; 32 * 1024];

        while offset < input_slice.len() && !self.reached_stream_end {
            let (status_result, consumed, produced) = {
                let decompress = self
                    .decompress
                    .as_mut()
                    .expect("decompress initialized on first feed");
                let before_in = decompress.total_in();
                let before_out = decompress.total_out();
                let status_result = decompress.decompress(
                    &input_slice[offset..],
                    &mut chunk_buf,
                    flate2::FlushDecompress::None,
                );
                let consumed = (decompress.total_in() - before_in) as usize;
                let produced = (decompress.total_out() - before_out) as usize;
                (status_result, consumed, produced)
            };
            let status = match status_result {
                Ok(s) => s,
                Err(e) => {
                    self.failed = true;
                    return Err(format!("Deflate streaming decompression error: {}", e));
                }
            };
            offset += consumed;

            self.record_progress(consumed, produced)?;

            if produced > 0 {
                if let Err(e) = on_output(&chunk_buf[..produced]) {
                    self.failed = true;
                    return Err(e);
                }
            }

            match status {
                flate2::Status::StreamEnd => {
                    self.reached_stream_end = true;
                    if offset < input_slice.len() {
                        self.failed = true;
                        return Err("trailing bytes after zlib stream end".to_string());
                    }
                    break;
                }
                flate2::Status::Ok | flate2::Status::BufError => {
                    if consumed == 0 && produced == 0 {
                        self.failed = true;
                        return Err(
                            "Deflate streaming decompression error: decoder made no progress"
                                .to_string(),
                        );
                    }
                }
            }
        }

        // Drain any remaining buffered decompressed bytes for the fed input.
        while !self.reached_stream_end {
            let (status_result, produced) = {
                let decompress = self
                    .decompress
                    .as_mut()
                    .expect("decompress initialized on first feed");
                let before_out = decompress.total_out();
                let status_result = decompress.decompress(
                    &[],
                    &mut chunk_buf,
                    flate2::FlushDecompress::None,
                );
                let produced = (decompress.total_out() - before_out) as usize;
                (status_result, produced)
            };
            let status = match status_result {
                Ok(s) => s,
                Err(e) => {
                    self.failed = true;
                    return Err(format!("Deflate streaming decompression error: {}", e));
                }
            };
            self.record_progress(0, produced)?;
            if produced > 0 {
                if let Err(e) = on_output(&chunk_buf[..produced]) {
                    self.failed = true;
                    return Err(e);
                }
            }
            match status {
                flate2::Status::StreamEnd => {
                    self.reached_stream_end = true;
                    break;
                }
                flate2::Status::Ok | flate2::Status::BufError => {
                    if produced == 0 {
                        break;
                    }
                }
            }
        }

        Ok(())
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn finish<F: FnMut(&[u8])>(&mut self, mut on_output: F) -> Result<(), String> {
        self.finish_fallible(|chunk| {
            on_output(chunk);
            Ok(())
        })
    }

    fn finish_fallible<F: FnMut(&[u8]) -> Result<(), String>>(
        &mut self,
        mut on_output: F,
    ) -> Result<(), String> {
        if self.failed {
            return Err("Deflate finish error: decoder in failed state".to_string());
        }
        if !self.fed_any_bytes {
            return Ok(());
        }
        if self.decompress.is_none() {
            // Fewer than 2 bytes were ever fed (buffered in
            // `pending_header`): not a complete stream of either format.
            self.failed = true;
            return Err("Deflate finish error: truncated or incomplete stream".to_string());
        }

        let mut chunk_buf = [0u8; 32 * 1024];
        while !self.reached_stream_end {
            let (status_result, produced) = {
                let decompress = self
                    .decompress
                    .as_mut()
                    .expect("decompress initialized on first feed");
                let before_out = decompress.total_out();
                let status_result = decompress.decompress(
                    &[],
                    &mut chunk_buf,
                    flate2::FlushDecompress::Finish,
                );
                let produced = (decompress.total_out() - before_out) as usize;
                (status_result, produced)
            };
            let status = match status_result {
                Ok(s) => s,
                Err(e) => {
                    self.failed = true;
                    return Err(format!("Deflate finish error: {}", e));
                }
            };
            self.record_progress(0, produced)?;
            if produced > 0 {
                if let Err(e) = on_output(&chunk_buf[..produced]) {
                    self.failed = true;
                    return Err(e);
                }
            }
            match status {
                flate2::Status::StreamEnd => {
                    self.reached_stream_end = true;
                    break;
                }
                flate2::Status::Ok | flate2::Status::BufError => {
                    if produced == 0 {
                        break;
                    }
                }
            }
        }

        if !self.reached_stream_end {
            self.failed = true;
            return Err("Deflate finish error: truncated or incomplete stream".to_string());
        }

        Ok(())
    }
}

/// Shared cumulative bomb guard enforced across the entire `StreamDecompressor`
/// pipeline (all stages combined, including `gzip` and `br`).
struct PipelineBudget {
    total_in: AtomicU64,
    total_out: AtomicU64,
    failed: AtomicBool,
    max_decoded_bytes: u64,
    ratio_check_threshold: u64,
    max_expansion_ratio: u64,
}

impl PipelineBudget {
    fn new(max_decoded_bytes: u64, ratio_check_threshold: u64, max_expansion_ratio: u64) -> Self {
        Self {
            total_in: AtomicU64::new(0),
            total_out: AtomicU64::new(0),
            failed: AtomicBool::new(false),
            max_decoded_bytes,
            ratio_check_threshold,
            max_expansion_ratio,
        }
    }

    fn is_failed(&self) -> bool {
        self.failed.load(Ordering::Relaxed)
    }

    fn mark_failed(&self) {
        self.failed.store(true, Ordering::Relaxed);
    }

    fn record_input(&self, n: usize) {
        let prev = self.total_in.load(Ordering::Relaxed);
        self.total_in
            .store(prev.saturating_add(n as u64), Ordering::Relaxed);
    }

    fn check_output_bytes(&self, out_bytes: u64) -> Result<(), &'static str> {
        if self.is_failed() {
            return Err("decompressor in failed state");
        }
        if out_bytes > self.max_decoded_bytes {
            self.mark_failed();
            return Err("decompressed output exceeded maximum limit");
        }
        let total_in = self.total_in.load(Ordering::Relaxed);
        if out_bytes > self.ratio_check_threshold
            && out_bytes > total_in.max(1).saturating_mul(self.max_expansion_ratio)
        {
            self.mark_failed();
            return Err("decompression expansion ratio exceeded limit");
        }
        Ok(())
    }

    fn record_final_output(&self, n: usize) -> Result<(), String> {
        let next_out = self
            .total_out
            .load(Ordering::Relaxed)
            .saturating_add(n as u64);
        self.total_out.store(next_out, Ordering::Relaxed);
        self.check_output_bytes(next_out)
            .map_err(|msg| format!("Decompression bomb guard triggered: {}", msg))
    }
}

/// Bounded `io::Write` sink for `flate2::write::MultiGzDecoder` and
/// `brotli::DecompressorWriter` that checks the pipeline's cumulative bomb cap
/// on every write call so bombs abort immediately instead of exhausting memory.
struct GuardedWriter {
    buf: Vec<u8>,
    stage_out: u64,
    budget: Arc<PipelineBudget>,
}

impl GuardedWriter {
    fn new(budget: Arc<PipelineBudget>) -> Self {
        Self {
            buf: Vec::new(),
            stage_out: 0,
            budget,
        }
    }
}

impl Write for GuardedWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.stage_out = self.stage_out.saturating_add(data.len() as u64);
        if let Err(msg) = self.budget.check_output_bytes(self.stage_out) {
            return Err(io::Error::new(ErrorKind::InvalidData, msg));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

enum StreamDecompressorInner {
    Gzip(flate2::write::MultiGzDecoder<GuardedWriter>),
    Deflate(StreamingZlibDecoder),
    Brotli(brotli::DecompressorWriter<GuardedWriter>),
    Zstd(RawZstdStream),
}

fn feed_chain_stage<F: FnMut(&[u8]) -> Result<(), String>>(
    inner: &mut StreamDecompressorInner,
    chunk: &[u8],
    mut on_output: F,
) -> Result<(), String> {
    match inner {
        StreamDecompressorInner::Gzip(d) => {
            for sub in chunk.chunks(4096) {
                d.write_all(sub)
                    .map_err(|e| format!("Gzip streaming decompression error: {}", e))?;
                let buf = &mut d.get_mut().buf;
                if !buf.is_empty() {
                    let res = on_output(buf);
                    buf.clear();
                    res?;
                }
            }
        }
        StreamDecompressorInner::Deflate(d) => {
            d.feed_fallible(chunk, &mut on_output)?;
        }
        StreamDecompressorInner::Brotli(d) => {
            for sub in chunk.chunks(4096) {
                d.write_all(sub)
                    .map_err(|e| format!("Brotli streaming decompression error: {}", e))?;
                let buf = &mut d.get_mut().buf;
                if !buf.is_empty() {
                    let res = on_output(buf);
                    buf.clear();
                    res?;
                }
            }
        }
        StreamDecompressorInner::Zstd(d) => {
            d.feed_streaming_fallible(chunk, &mut on_output)
                .map_err(|e| {
                    if e.code == -3 {
                        format!("Zstd flush error: {}", e.error)
                    } else {
                        format!("Zstd streaming decompression error: {}", e.error)
                    }
                })?;
        }
    }
    Ok(())
}

/// Feed `chunk` through a non-empty stage chain, forwarding each stage's
/// output chunks straight into the next stage and aborting upstream immediately
/// if any downstream stage or bomb guard returns an error.
fn feed_pipeline<F: FnMut(&[u8]) -> Result<(), String>>(
    stages: &mut [StreamDecompressorInner],
    chunk: &[u8],
    on_output: &mut F,
) -> Result<(), String> {
    let (first, rest) = stages.split_first_mut().expect("stage chain is non-empty");
    if rest.is_empty() {
        return feed_chain_stage(first, chunk, on_output);
    }
    feed_chain_stage(first, chunk, &mut |out: &[u8]| feed_pipeline(rest, out, on_output))
}

/// Finish one stage, streaming any final output directly into `on_output`.
fn finish_chain_stage<F: FnMut(&[u8]) -> Result<(), String>>(
    inner: StreamDecompressorInner,
    mut on_output: F,
) -> Result<(), String> {
    match inner {
        StreamDecompressorInner::Gzip(d) => {
            let writer = d.finish().map_err(|e| format!("Gzip finish error: {}", e))?;
            for sub in writer.buf.chunks(32 * 1024) {
                on_output(sub)?;
            }
            Ok(())
        }
        StreamDecompressorInner::Deflate(mut d) => d.finish_fallible(&mut on_output),
        StreamDecompressorInner::Brotli(mut d) => {
            d.flush()
                .map_err(|e| format!("Brotli flush error: {}", e))?;
            d.close()
                .map_err(|e| format!("Brotli close/finish error: {}", e))?;
            let writer = d
                .into_inner()
                .map_err(|_| "Brotli close/finish error".to_string())?;
            for sub in writer.buf.chunks(32 * 1024) {
                on_output(sub)?;
            }
            Ok(())
        }
        StreamDecompressorInner::Zstd(d) => {
            // Truncated (fed bytes but no complete frame) and sticky
            // decode failures must error here instead of silently
            // accepting the partial output. The outer fed_any_bytes
            // guard in `StreamDecompressor::finish` already covers the
            // never-fed empty case.
            d.finish()
                .map_err(|e| format!("Zstd finish error: {}", e))
        }
    }
}

/// Finish all stages in decode order, streaming each stage's flushed output
/// directly through downstream stages without collecting unbounded intermediate
/// buffers.
fn finish_pipeline<F: FnMut(&[u8]) -> Result<(), String>>(
    mut stages: Vec<StreamDecompressorInner>,
    on_output: &mut F,
) -> Result<(), String> {
    if stages.is_empty() {
        return Ok(());
    }
    let first = stages.remove(0);
    if stages.is_empty() {
        return finish_chain_stage(first, on_output);
    }
    finish_chain_stage(first, &mut |out: &[u8]| feed_pipeline(&mut stages, out, on_output))?;
    finish_pipeline(stages, on_output)
}

/// Progressive streaming decompressor supporting gzip, deflate, br, and zstd.
///
/// Chained `Content-Encoding` values (e.g. `deflate, gzip` or repeated
/// `Content-Encoding` headers) are decoded as a pipeline in reverse order
/// of listing: the last-listed (outermost) encoding is removed first.
pub struct StreamDecompressor {
    /// Decode stages in decode order (outermost encoding first).
    stages: Vec<StreamDecompressorInner>,
    budget: Arc<PipelineBudget>,
    fed_any_bytes: bool,
}

impl StreamDecompressor {
    /// Create a decompressor for a single `Content-Encoding` value, which
    /// may itself be a comma-separated chain (e.g. `"gzip, gzip"`).
    /// Returns `None` for `identity`/empty, unsupported encodings, or chains
    /// exceeding `MAX_ENCODING_CHAIN_DEPTH`.
    pub fn new(encoding: &str) -> Option<Self> {
        Self::new_chain(&[encoding])
    }

    /// Create a chained decompressor from every `Content-Encoding` header
    /// value, in listed order. Each value may be comma-separated;
    /// `identity` tokens are no-ops and are skipped. Returns `None` when
    /// no real decoding stage remains, any token is unsupported, or chain
    /// depth exceeds `MAX_ENCODING_CHAIN_DEPTH`.
    pub fn new_chain(values: &[&str]) -> Option<Self> {
        Self::new_chain_with_limits(
            values,
            ZSTD_MAX_DECODED_BYTES,
            ZSTD_RATIO_CHECK_THRESHOLD,
            ZSTD_MAX_EXPANSION_RATIO,
        )
    }

    fn new_chain_with_limits(
        values: &[&str],
        max_decoded_bytes: u64,
        ratio_check_threshold: u64,
        max_expansion_ratio: u64,
    ) -> Option<Self> {
        let listed = parse_content_encoding_list(values.iter().copied());
        let budget = Arc::new(PipelineBudget::new(
            max_decoded_bytes,
            ratio_check_threshold,
            max_expansion_ratio,
        ));
        let mut stages = Vec::new();
        // Last-listed encoding was applied last, so decode it first.
        for token in listed.iter().rev() {
            if token == "identity" {
                continue;
            }
            if stages.len() >= MAX_ENCODING_CHAIN_DEPTH {
                return None;
            }
            let stage = match token.as_str() {
                "gzip" | "x-gzip" => StreamDecompressorInner::Gzip(
                    flate2::write::MultiGzDecoder::new(GuardedWriter::new(budget.clone())),
                ),
                "deflate" => StreamDecompressorInner::Deflate(StreamingZlibDecoder::with_limits(
                    max_decoded_bytes,
                    ratio_check_threshold,
                    max_expansion_ratio,
                )),
                "br" => StreamDecompressorInner::Brotli(brotli::DecompressorWriter::new(
                    GuardedWriter::new(budget.clone()),
                    4096,
                )),
                "zstd" => StreamDecompressorInner::Zstd(RawZstdStream::with_limits(
                    max_decoded_bytes,
                    ratio_check_threshold,
                    max_expansion_ratio,
                )?),
                _ => return None,
            };
            stages.push(stage);
        }
        if stages.is_empty() {
            return None;
        }
        Some(Self {
            stages,
            budget,
            fed_any_bytes: false,
        })
    }

    /// Create a chained decompressor from all `Content-Encoding` headers
    /// in a response header list.
    pub fn new_for_headers(headers: &[(String, String)]) -> Option<Self> {
        Self::new_chain(&content_encoding_header_values(headers))
    }

    /// Feed a compressed chunk through every decode stage in order,
    /// invoking `on_output` with any fully decompressed bytes.
    pub fn feed<F: FnMut(&[u8])>(&mut self, chunk: &[u8], mut on_output: F) -> Result<(), String> {
        if self.budget.is_failed() {
            return Err("Decompression error: decoder in failed state".to_string());
        }
        if chunk.is_empty() {
            return Ok(());
        }
        self.fed_any_bytes = true;
        self.budget.record_input(chunk.len());
        let budget = &self.budget;
        let mut emit = |out: &[u8]| -> Result<(), String> {
            if out.is_empty() {
                return Ok(());
            }
            budget.record_final_output(out.len())?;
            on_output(out);
            Ok(())
        };
        let res = feed_pipeline(&mut self.stages, chunk, &mut emit);
        if res.is_err() {
            self.budget.mark_failed();
        }
        res
    }

    /// Complete decompression, flushing each stage into the next in
    /// decode order. Any stage failure fails the whole body.
    /// Returns `Ok(())` cleanly when no bytes were ever fed (e.g. 0-byte `200 OK`
    /// responses carrying a `Content-Encoding` header across H1/H2/H3).
    pub fn finish<F: FnMut(&[u8])>(self, mut on_output: F) -> Result<(), String> {
        if self.budget.is_failed() {
            return Err("Decompression finish error: decoder in failed state".to_string());
        }
        if !self.fed_any_bytes {
            return Ok(());
        }
        let budget = self.budget;
        let mut emit = |out: &[u8]| -> Result<(), String> {
            if out.is_empty() {
                return Ok(());
            }
            budget.record_final_output(out.len())?;
            on_output(out);
            Ok(())
        };
        let res = finish_pipeline(self.stages, &mut emit);
        if res.is_err() {
            budget.mark_failed();
        }
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;

    #[test]
    fn test_decompress_gzip() {
        let original = b"Hello, Zawra Browser Compression Pipeline!";
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(original).unwrap();
        let compressed = encoder.finish().unwrap();

        let decompressed = decompress_payload("gzip", &compressed).unwrap();
        assert_eq!(decompressed, original);
    }

    #[test]
    fn test_decompress_identity() {
        let original = b"Plain uncompressed text";
        let out = decompress_payload("identity", original).unwrap();
        assert_eq!(out, original);
    }

    fn gzip_encode(data: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    fn zlib_encode(data: &[u8]) -> Vec<u8> {
        use flate2::write::ZlibEncoder;
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn test_decompress_double_gzip_chain_exact() {
        let original = b"double gzip chained payload ".repeat(30);
        // Applied gzip first, then gzip again (outer).
        let body = gzip_encode(&gzip_encode(&original));
        assert_eq!(decompress_payload("gzip, gzip", &body).unwrap(), original);
        assert_eq!(
            decompress_payload_for_values(&["gzip", "gzip"], &body).unwrap(),
            original
        );
    }

    #[test]
    fn test_decompress_deflate_then_gzip_chain_exact() {
        let original = b"deflate-then-gzip chained payload ".repeat(30);
        // Applied deflate first, then gzip (outer).
        let body = gzip_encode(&zlib_encode(&original));
        assert_eq!(decompress_payload("deflate, gzip", &body).unwrap(), original);
    }

    #[test]
    fn test_streaming_chained_deflate_then_gzip_exact() {
        let original = b"streaming deflate,gzip chain payload ".repeat(30);
        let body = gzip_encode(&zlib_encode(&original));

        // Comma-separated single value.
        let mut dec = StreamDecompressor::new("deflate, gzip").expect("chain dec");
        let mut out = Vec::new();
        for chunk in body.chunks(7) {
            dec.feed(chunk, |b| out.extend_from_slice(b)).expect("feed chain");
        }
        dec.finish(|b| out.extend_from_slice(b)).expect("finish chain");
        assert_eq!(out, original);

        // Two separate header values must produce the same pipeline.
        let mut dec = StreamDecompressor::new_chain(&["deflate", "gzip"]).expect("chain dec");
        let mut out = Vec::new();
        for chunk in body.chunks(11) {
            dec.feed(chunk, |b| out.extend_from_slice(b)).expect("feed chain");
        }
        dec.finish(|b| out.extend_from_slice(b)).expect("finish chain");
        assert_eq!(out, original);
    }

    #[test]
    fn test_streaming_double_gzip_via_headers_exact() {
        let original = b"two gzip headers payload ".repeat(30);
        let body = gzip_encode(&gzip_encode(&original));
        let headers = vec![
            ("content-encoding".to_string(), "gzip".to_string()),
            ("Content-Encoding".to_string(), "gzip".to_string()),
        ];
        let mut dec = StreamDecompressor::new_for_headers(&headers).expect("header chain dec");
        let mut out = Vec::new();
        for chunk in body.chunks(9) {
            dec.feed(chunk, |b| out.extend_from_slice(b)).expect("feed chain");
        }
        dec.finish(|b| out.extend_from_slice(b)).expect("finish chain");
        assert_eq!(out, original);
    }

    #[test]
    fn test_chained_identity_noop_and_unknown() {
        let original = b"identity chain payload ".repeat(10);
        let body = gzip_encode(&original);
        // identity applied first (noop), gzip outer.
        assert_eq!(decompress_payload("identity, gzip", &body).unwrap(), original);
        assert!(StreamDecompressor::new("identity").is_none());
        assert!(StreamDecompressor::new("gzip, bogus").is_none());
        assert!(decompress_payload("gzip, bogus", &body).is_err());
    }

    #[test]
    fn test_chained_corrupt_outer_layer_errors() {
        let original = b"corrupt outer payload ".repeat(30);
        let mut body = gzip_encode(&gzip_encode(&original));
        // Flip a byte in the outer gzip CRC trailer (last 8 bytes are
        // CRC32 + ISIZE), so the outer stage must fail.
        let n = body.len();
        body[n - 8] ^= 0xFF;

        assert!(decompress_payload("gzip, gzip", &body).is_err());

        let mut dec = StreamDecompressor::new("gzip, gzip").expect("chain dec");
        let mut out = Vec::new();
        let mut failed = false;
        for chunk in body.chunks(13) {
            if dec.feed(chunk, |b| out.extend_from_slice(b)).is_err() {
                failed = true;
                break;
            }
        }
        if !failed {
            assert!(
                dec.finish(|b| out.extend_from_slice(b)).is_err(),
                "corrupt outer gzip layer must fail streaming finish"
            );
        }
    }

    #[test]
    fn test_streaming_decompress_gzip_chunks() {
        let original = b"Chunked progressive streaming gzip test payload with lots of repetitive text for good compression ratios! ".repeat(50);
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&original).unwrap();
        let compressed = encoder.finish().unwrap();

        let mut decompressor = StreamDecompressor::new("gzip").expect("create gzip decompressor");
        let mut output = Vec::new();

        // Feed in small arbitrary chunk sizes (e.g. 17 bytes)
        for chunk in compressed.chunks(17) {
            decompressor.feed(chunk, |decompressed| {
                output.extend_from_slice(decompressed);
            }).expect("feed chunk");
        }

        decompressor.finish(|decompressed| {
            output.extend_from_slice(decompressed);
        }).expect("finish gzip decompressor");

        assert_eq!(output, original);
    }

    #[test]
    fn test_streaming_decompress_deflate_chunks() {
        use flate2::write::ZlibEncoder;
        let original = b"Chunked progressive streaming deflate test payload! ".repeat(40);
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&original).unwrap();
        let compressed = encoder.finish().unwrap();

        let mut decompressor = StreamDecompressor::new("deflate").expect("create deflate decompressor");
        let mut output = Vec::new();

        for chunk in compressed.chunks(13) {
            decompressor.feed(chunk, |decompressed| {
                output.extend_from_slice(decompressed);
            }).expect("feed chunk");
        }

        decompressor.finish(|decompressed| {
            output.extend_from_slice(decompressed);
        }).expect("finish deflate decompressor");

        assert_eq!(output, original);
    }

    #[test]
    fn test_streaming_decompress_deflate_truncated_finish_fails() {
        use flate2::write::ZlibEncoder;
        let mut original = Vec::with_capacity(4096);
        let mut x: u32 = 0x9E37_79B9;
        for _ in 0..4096 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            original.push((x & 0xFF) as u8);
        }
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&original).unwrap();
        let compressed = encoder.finish().unwrap();
        assert!(compressed.len() > 250);

        for &cut in &[12usize, 200, compressed.len() - 1] {
            let truncated = &compressed[..cut];
            let mut decompressor =
                StreamDecompressor::new("deflate").expect("create deflate decompressor");
            let mut output = Vec::new();
            for chunk in truncated.chunks(13) {
                decompressor
                    .feed(chunk, |decompressed| output.extend_from_slice(decompressed))
                    .expect("feed truncated deflate chunk");
            }
            let err = decompressor
                .finish(|decompressed| output.extend_from_slice(decompressed))
                .expect_err("truncated deflate stream must fail finish");
            assert!(
                err.contains("truncated or incomplete stream"),
                "expected truncated error for cut={}, got: {}",
                cut,
                err
            );
        }
    }

    #[test]
    fn test_streaming_decompress_deflate_midstream_corrupted_fails() {
        use flate2::write::ZlibEncoder;
        let mut original = Vec::with_capacity(4096);
        let mut x: u32 = 0x9E37_79B9;
        for _ in 0..4096 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            original.push((x & 0xFF) as u8);
        }
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&original).unwrap();
        let compressed = encoder.finish().unwrap();
        assert!(compressed.len() > 250);

        let garbage = b"\xff\x00\xfe\x01\xde\xad\xbe\xef\x13\x37\xca\xfe\xba\xbe\x42\x99".repeat(8);
        for &cut in &[12usize, 200] {
            let mut corrupted = compressed[..cut].to_vec();
            corrupted.extend_from_slice(&garbage);

            let mut decompressor =
                StreamDecompressor::new("deflate").expect("create deflate decompressor");
            let mut output = Vec::new();
            let mut failed_in_feed = false;
            for chunk in corrupted.chunks(17) {
                if decompressor
                    .feed(chunk, |decompressed| output.extend_from_slice(decompressed))
                    .is_err()
                {
                    failed_in_feed = true;
                    break;
                }
            }
            if failed_in_feed {
                // Sticky failure: subsequent feed and finish must remain failed.
                assert!(
                    decompressor.feed(&compressed, |_| {}).is_err(),
                    "feed after deflate error must stay failed (cut={})",
                    cut
                );
                assert!(
                    decompressor.finish(|_| {}).is_err(),
                    "finish after deflate error must stay failed (cut={})",
                    cut
                );
            } else {
                assert!(
                    decompressor
                        .finish(|decompressed| output.extend_from_slice(decompressed))
                        .is_err(),
                    "corrupted deflate stream (cut={}) must fail on finish",
                    cut
                );
            }
        }
    }

    #[test]
    fn test_streaming_decompress_deflate_empty_zlib_stream_ok() {
        use flate2::write::ZlibEncoder;
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(b"").unwrap();
        let compressed = encoder.finish().unwrap();

        let mut decompressor =
            StreamDecompressor::new("deflate").expect("create deflate decompressor");
        let mut output = Vec::new();
        for chunk in compressed.chunks(1) {
            decompressor
                .feed(chunk, |decompressed| output.extend_from_slice(decompressed))
                .expect("feed empty zlib stream byte");
        }
        decompressor
            .finish(|decompressed| output.extend_from_slice(decompressed))
            .expect("finish empty zlib stream");
        assert!(output.is_empty());
    }

    #[test]
    fn test_streaming_decompress_brotli_chunks() {
        use brotli::CompressorWriter;
        let original = b"Chunked progressive streaming brotli test payload! ".repeat(40);
        let mut compressed = Vec::new();
        {
            let mut writer = CompressorWriter::new(&mut compressed, 4096, 5, 22);
            writer.write_all(&original).unwrap();
        }

        let mut decompressor = StreamDecompressor::new("br").expect("create br decompressor");
        let mut output = Vec::new();

        for chunk in compressed.chunks(11) {
            decompressor.feed(chunk, |decompressed| {
                output.extend_from_slice(decompressed);
            }).expect("feed chunk");
        }

        decompressor.finish(|decompressed| {
            output.extend_from_slice(decompressed);
        }).expect("finish br decompressor");

        assert_eq!(output, original);
    }

    #[test]
    fn test_streaming_decompress_zstd_chunks() {
        let original = b"Chunked progressive streaming zstd test payload! ".repeat(40);
        let compressed = zstd::encode_all(&original[..], 3).unwrap();

        let mut decompressor = StreamDecompressor::new("zstd").expect("create zstd decompressor");
        let mut output = Vec::new();

        for chunk in compressed.chunks(19) {
            decompressor.feed(chunk, |decompressed| {
                output.extend_from_slice(decompressed);
            }).expect("feed chunk");
        }

        decompressor.finish(|decompressed| {
            output.extend_from_slice(decompressed);
        }).expect("finish zstd decompressor");

        assert_eq!(output, original);
    }

    #[test]
    fn test_streaming_decompress_zstd_truncated_finish_fails() {
        let original =
            b"Truncated zstd streaming payload that must not finish cleanly! ".repeat(40);
        let compressed = zstd::encode_all(&original[..], 3).unwrap();
        let truncated = &compressed[..compressed.len() / 2];

        let mut decompressor = StreamDecompressor::new("zstd").expect("create zstd decompressor");
        let mut output = Vec::new();
        for chunk in truncated.chunks(19) {
            decompressor
                .feed(chunk, |decompressed| output.extend_from_slice(decompressed))
                .expect("feed truncated chunk");
        }

        let err = decompressor
            .finish(|decompressed| output.extend_from_slice(decompressed))
            .expect_err("truncated zstd frame must fail finish");
        assert!(
            err.contains("truncated zstd frame"),
            "truncated finish error must mention truncated zstd frame, got: {}",
            err
        );
    }

    #[test]
    fn test_streaming_decompress_zstd_multi_frame_chunks() {
        let first = b"first zstd frame payload ".repeat(20);
        let second = b"second zstd frame payload ".repeat(20);
        let mut compressed = zstd::encode_all(&first[..], 3).unwrap();
        compressed.extend_from_slice(&zstd::encode_all(&second[..], 3).unwrap());

        let mut decompressor = StreamDecompressor::new("zstd").expect("create zstd decompressor");
        let mut output = Vec::new();
        for chunk in compressed.chunks(23) {
            decompressor
                .feed(chunk, |decompressed| output.extend_from_slice(decompressed))
                .expect("feed multi-frame chunk");
        }
        decompressor
            .finish(|decompressed| output.extend_from_slice(decompressed))
            .expect("finish multi-frame zstd decompressor");

        let mut expected = first.clone();
        expected.extend_from_slice(&second);
        assert_eq!(output, expected);
    }

    #[test]
    fn test_streaming_decompress_empty_body_finish_ok() {
        for encoding in ["gzip", "deflate", "br", "zstd"] {
            let mut decompressor =
                StreamDecompressor::new(encoding).expect("create decompressor");
            let mut output = Vec::new();
            decompressor
                .feed(&[], |chunk| output.extend_from_slice(chunk))
                .expect("empty feed must succeed");
            decompressor
                .finish(|chunk| output.extend_from_slice(chunk))
                .unwrap_or_else(|e| panic!("empty finish for {} failed: {}", encoding, e));
            assert!(output.is_empty(), "empty body for {} must emit 0 bytes", encoding);
        }
    }

    #[test]
    fn test_ffi_brotli_decoder_stateful_streaming() {
        use brotli::CompressorWriter;
        let original = b"Stateful FFI brotli streaming payload across chunks! ".repeat(30);
        let mut compressed = Vec::new();
        {
            let mut writer = CompressorWriter::new(&mut compressed, 4096, 5, 22);
            writer.write_all(&original).unwrap();
        }

        let handle = znet_brotli_decoder_new();
        assert!(!handle.is_null());

        let mut output = Vec::new();
        let mut out_buf = [0u8; 64];
        for chunk in compressed.chunks(9) {
            let mut produced: usize = 0;
            let rc = znet_brotli_decoder_feed(
                handle,
                chunk.as_ptr(),
                chunk.len(),
                out_buf.as_mut_ptr(),
                out_buf.len(),
                &mut produced,
            );
            assert_eq!(rc, 0);
            output.extend_from_slice(&out_buf[..produced]);
            // Drain any remaining buffered decompressed bytes when output buffer filled
            while produced == out_buf.len() {
                produced = 0;
                let rc2 = znet_brotli_decoder_feed(
                    handle,
                    chunk.as_ptr(),
                    0,
                    out_buf.as_mut_ptr(),
                    out_buf.len(),
                    &mut produced,
                );
                assert_eq!(rc2, 0);
                output.extend_from_slice(&out_buf[..produced]);
            }
        }

        assert_eq!(znet_brotli_decoder_finish(handle), 0);
        // Drain any final bytes flushed by finish
        loop {
            let mut produced: usize = 0;
            let rc = znet_brotli_decoder_feed(
                handle,
                original.as_ptr(),
                0,
                out_buf.as_mut_ptr(),
                out_buf.len(),
                &mut produced,
            );
            assert_eq!(rc, 0);
            if produced == 0 {
                break;
            }
            output.extend_from_slice(&out_buf[..produced]);
        }

        znet_brotli_decoder_free(handle);
        assert_eq!(output, original);
    }

    #[test]
    fn test_ffi_zstd_decoder_stateful_streaming() {
        let original = b"Stateful FFI zstd streaming payload across chunks! ".repeat(30);
        let compressed = zstd::encode_all(&original[..], 3).unwrap();

        let handle = znet_zstd_decoder_new();
        assert!(!handle.is_null());

        let mut output = Vec::new();
        let mut out_buf = [0u8; 64];
        for chunk in compressed.chunks(11) {
            let mut produced: usize = 0;
            let rc = znet_zstd_decoder_feed(
                handle,
                chunk.as_ptr(),
                chunk.len(),
                out_buf.as_mut_ptr(),
                out_buf.len(),
                &mut produced,
            );
            assert_eq!(rc, 0);
            output.extend_from_slice(&out_buf[..produced]);
            while produced == out_buf.len() {
                produced = 0;
                let rc2 = znet_zstd_decoder_feed(
                    handle,
                    chunk.as_ptr(),
                    0,
                    out_buf.as_mut_ptr(),
                    out_buf.len(),
                    &mut produced,
                );
                assert_eq!(rc2, 0);
                output.extend_from_slice(&out_buf[..produced]);
            }
        }

        assert_eq!(znet_zstd_decoder_finish(handle), 0);
        loop {
            let mut produced: usize = 0;
            let rc = znet_zstd_decoder_feed(
                handle,
                original.as_ptr(),
                0,
                out_buf.as_mut_ptr(),
                out_buf.len(),
                &mut produced,
            );
            assert_eq!(rc, 0);
            if produced == 0 {
                break;
            }
            output.extend_from_slice(&out_buf[..produced]);
        }

        znet_zstd_decoder_free(handle);
        assert_eq!(output, original);
    }

    #[test]
    fn test_ffi_null_input_zero_len_drain() {
        use brotli::CompressorWriter;
        let original = b"Null-input drain test payload across FFI boundary! ".repeat(20);

        let mut br_compressed = Vec::new();
        {
            let mut writer = CompressorWriter::new(&mut br_compressed, 4096, 5, 22);
            writer.write_all(&original).unwrap();
        }
        let br_handle = znet_brotli_decoder_new();
        assert!(!br_handle.is_null());
        let mut br_out = Vec::new();
        let mut out_buf = [0u8; 64];
        let mut produced: usize = 0;
        assert_eq!(
            znet_brotli_decoder_feed(
                br_handle,
                br_compressed.as_ptr(),
                br_compressed.len(),
                out_buf.as_mut_ptr(),
                out_buf.len(),
                &mut produced,
            ),
            0
        );
        br_out.extend_from_slice(&out_buf[..produced]);
        while produced == out_buf.len() {
            produced = 0;
            assert_eq!(
                znet_brotli_decoder_feed(
                    br_handle,
                    std::ptr::null(),
                    0,
                    out_buf.as_mut_ptr(),
                    out_buf.len(),
                    &mut produced,
                ),
                0
            );
            br_out.extend_from_slice(&out_buf[..produced]);
        }
        assert_eq!(znet_brotli_decoder_finish(br_handle), 0);
        loop {
            produced = 0;
            assert_eq!(
                znet_brotli_decoder_feed(
                    br_handle,
                    std::ptr::null(),
                    0,
                    out_buf.as_mut_ptr(),
                    out_buf.len(),
                    &mut produced,
                ),
                0
            );
            if produced == 0 {
                break;
            }
            br_out.extend_from_slice(&out_buf[..produced]);
        }
        assert_eq!(
            znet_brotli_decoder_feed(
                br_handle,
                std::ptr::null(),
                1,
                out_buf.as_mut_ptr(),
                out_buf.len(),
                &mut produced,
            ),
            -1
        );
        znet_brotli_decoder_free(br_handle);
        assert_eq!(br_out, original);

        let zstd_compressed = zstd::encode_all(&original[..], 3).unwrap();
        let zstd_handle = znet_zstd_decoder_new();
        assert!(!zstd_handle.is_null());
        let mut zstd_out = Vec::new();
        produced = 0;
        assert_eq!(
            znet_zstd_decoder_feed(
                zstd_handle,
                zstd_compressed.as_ptr(),
                zstd_compressed.len(),
                out_buf.as_mut_ptr(),
                out_buf.len(),
                &mut produced,
            ),
            0
        );
        zstd_out.extend_from_slice(&out_buf[..produced]);
        while produced == out_buf.len() {
            produced = 0;
            assert_eq!(
                znet_zstd_decoder_feed(
                    zstd_handle,
                    std::ptr::null(),
                    0,
                    out_buf.as_mut_ptr(),
                    out_buf.len(),
                    &mut produced,
                ),
                0
            );
            zstd_out.extend_from_slice(&out_buf[..produced]);
        }
        assert_eq!(znet_zstd_decoder_finish(zstd_handle), 0);
        assert_eq!(
            znet_zstd_decoder_feed(
                zstd_handle,
                std::ptr::null(),
                1,
                out_buf.as_mut_ptr(),
                out_buf.len(),
                &mut produced,
            ),
            -1
        );
        znet_zstd_decoder_free(zstd_handle);
        assert_eq!(zstd_out, original);
    }

    #[test]
    fn test_ffi_zstd_decoder_finish_detects_truncated_and_accepts_complete() {
        let original = b"Zstd truncation and frame-completion check payload! ".repeat(1000);
        let compressed = zstd::encode_all(&original[..], 3).unwrap();
        assert!(compressed.len() > 20);

        // Truncated frame must return -2 on finish
        let truncated = &compressed[..compressed.len() / 2];
        let trunc_handle = znet_zstd_decoder_new();
        assert!(!trunc_handle.is_null());
        let mut out_buf = [0u8; 256];
        let mut produced: usize = 0;
        let rc = znet_zstd_decoder_feed(
            trunc_handle,
            truncated.as_ptr(),
            truncated.len(),
            out_buf.as_mut_ptr(),
            out_buf.len(),
            &mut produced,
        );
        assert_eq!(rc, 0);
        assert_eq!(znet_zstd_decoder_finish(trunc_handle), -2);
        znet_zstd_decoder_free(trunc_handle);

        // Complete frame must return 0 on finish and decode identically
        let ok_handle = znet_zstd_decoder_new();
        assert!(!ok_handle.is_null());
        let mut decoded = Vec::new();
        for chunk in compressed.chunks(37) {
            produced = 0;
            assert_eq!(
                znet_zstd_decoder_feed(
                    ok_handle,
                    chunk.as_ptr(),
                    chunk.len(),
                    out_buf.as_mut_ptr(),
                    out_buf.len(),
                    &mut produced,
                ),
                0
            );
            decoded.extend_from_slice(&out_buf[..produced]);
            while produced == out_buf.len() {
                produced = 0;
                assert_eq!(
                    znet_zstd_decoder_feed(
                        ok_handle,
                        std::ptr::null(),
                        0,
                        out_buf.as_mut_ptr(),
                        out_buf.len(),
                        &mut produced,
                    ),
                    0
                );
                decoded.extend_from_slice(&out_buf[..produced]);
            }
        }
        assert_eq!(znet_zstd_decoder_finish(ok_handle), 0);
        znet_zstd_decoder_free(ok_handle);
        assert_eq!(decoded, original);
    }

    #[test]
    fn test_ffi_zstd_decoder_sticky_failure_and_out_produced_zeroed() {
        let mut out_buf = [0u8; 64];

        // Null handle: error, and *out_produced is zeroed (sentinel cleared).
        let mut produced: usize = 999;
        assert_eq!(
            znet_zstd_decoder_feed(
                std::ptr::null_mut(),
                b"x".as_ptr(),
                1,
                out_buf.as_mut_ptr(),
                out_buf.len(),
                &mut produced,
            ),
            -1
        );
        assert_eq!(produced, 0);

        // Garbage input fails the decode; the failure is sticky.
        let handle = znet_zstd_decoder_new();
        assert!(!handle.is_null());
        let garbage = b"this is definitely not a zstd frame at all, repeated! ".repeat(4);
        produced = 999;
        let rc = znet_zstd_decoder_feed(
            handle,
            garbage.as_ptr(),
            garbage.len(),
            out_buf.as_mut_ptr(),
            out_buf.len(),
            &mut produced,
        );
        assert!(rc < 0, "garbage zstd input must error, got {}", rc);
        assert_eq!(produced, 0, "error return must zero *out_produced");

        // finish() on the failed state must error, not report success.
        assert_eq!(znet_zstd_decoder_finish(handle), -2);

        // Sticky: feeding valid bytes (and draining) after the failure
        // keeps erroring with *out_produced zeroed.
        let valid = zstd::encode_all(b"valid payload after failure".as_ref(), 3).unwrap();
        produced = 999;
        let rc = znet_zstd_decoder_feed(
            handle,
            valid.as_ptr(),
            valid.len(),
            out_buf.as_mut_ptr(),
            out_buf.len(),
            &mut produced,
        );
        assert!(rc < 0, "feed after failure must stay failed, got {}", rc);
        assert_eq!(produced, 0);

        produced = 999;
        let rc = znet_zstd_decoder_feed(
            handle,
            std::ptr::null(),
            0,
            out_buf.as_mut_ptr(),
            out_buf.len(),
            &mut produced,
        );
        assert!(rc < 0, "drain after failure must stay failed, got {}", rc);
        assert_eq!(produced, 0);

        assert_eq!(znet_zstd_decoder_finish(handle), -2);
        znet_zstd_decoder_free(handle);
    }

    #[test]
    fn test_streaming_decompress_zstd_bounded_chunks() {
        // Build a 160 KiB payload with varied bytes so its compression ratio
        // stays well below the expansion guard while spanning multiple 32 KiB chunks.
        let mut original = Vec::with_capacity(160 * 1024);
        let mut x: u32 = 0x1234_5678;
        for _ in 0..(160 * 1024) {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            original.push((x & 0xFF) as u8);
        }
        let compressed = zstd::encode_all(&original[..], 3).unwrap();

        let mut decompressor = StreamDecompressor::new("zstd").expect("create zstd decompressor");
        let mut output = Vec::new();
        let mut chunk_sizes = Vec::new();

        // Feed the entire frame in one call; output must be streamed in <= 32 KiB chunks.
        decompressor
            .feed(&compressed, |decompressed| {
                chunk_sizes.push(decompressed.len());
                output.extend_from_slice(decompressed);
            })
            .expect("bounded zstd stream feed");
        decompressor
            .finish(|decompressed| output.extend_from_slice(decompressed))
            .expect("bounded zstd stream finish");

        assert_eq!(output, original);
        assert!(
            chunk_sizes.len() > 1,
            "expected multiple streamed chunks, got {:?}",
            chunk_sizes
        );
        assert!(
            chunk_sizes.iter().all(|&sz| sz <= 32 * 1024),
            "every streamed chunk must be bounded to <= 32 KiB, got {:?}",
            chunk_sizes
        );
    }

    #[test]
    fn test_streaming_decompress_zstd_bomb_rejected_and_sticky() {
        // 2 MiB of zeros compresses to ~100 bytes (> 20,000x expansion ratio).
        let bomb = zstd::encode_all(&vec![0u8; 2 * 1024 * 1024][..], 3).unwrap();
        assert!(bomb.len() < 1024);

        let mut decompressor = StreamDecompressor::new("zstd").expect("create zstd decompressor");
        let mut total_emitted = 0usize;
        let err = decompressor
            .feed(&bomb, |chunk| total_emitted += chunk.len())
            .expect_err("zstd bomb must be rejected by expansion ratio guard");
        assert!(
            err.contains("expansion ratio"),
            "unexpected bomb error message: {}",
            err
        );
        assert!(
            total_emitted <= (ZSTD_RATIO_CHECK_THRESHOLD as usize) + 32 * 1024,
            "bomb must be aborted near threshold, emitted {} bytes",
            total_emitted
        );

        // Sticky failure: subsequent feed and finish must also fail.
        let valid = zstd::encode_all(b"hello".as_ref(), 3).unwrap();
        assert!(
            decompressor.feed(&valid, |_| {}).is_err(),
            "feed after bomb failure must stay failed"
        );
        assert!(
            decompressor.finish(|_| {}).is_err(),
            "finish after bomb failure must stay failed"
        );
    }

    #[test]
    fn test_raw_zstd_stream_max_decoded_bytes_cap_latches_failed() {
        // Verify absolute decoded output cap independent of expansion ratio.
        let payload = vec![b'A'; 128 * 1024];
        let compressed = zstd::encode_all(&payload[..], 1).unwrap();
        let mut stream = RawZstdStream::with_limits(64 * 1024, 10 * 1024 * 1024, 1_000_000)
            .expect("create limited RawZstdStream");
        let err = stream
            .feed_streaming(&compressed, |_| {})
            .expect_err("output exceeding max_decoded_bytes must fail");
        assert_eq!(err.code, -2);
        assert!(stream.failed);
        assert!(stream.finish().is_err());
    }

    #[test]
    fn test_ffi_zstd_decoder_bomb_rejected_with_bounded_out_buf() {
        let bomb = zstd::encode_all(&vec![0u8; 2 * 1024 * 1024][..], 3).unwrap();
        let handle = znet_zstd_decoder_new();
        assert!(!handle.is_null());

        let mut out_buf = [0u8; 4096];
        let mut total_decoded = 0usize;
        let mut failed_rc = 0;

        let mut produced: usize = 0;
        let mut rc = znet_zstd_decoder_feed(
            handle,
            bomb.as_ptr(),
            bomb.len(),
            out_buf.as_mut_ptr(),
            out_buf.len(),
            &mut produced,
        );
        if rc == 0 {
            total_decoded += produced;
            while produced == out_buf.len() {
                produced = 0;
                rc = znet_zstd_decoder_feed(
                    handle,
                    std::ptr::null(),
                    0,
                    out_buf.as_mut_ptr(),
                    out_buf.len(),
                    &mut produced,
                );
                if rc != 0 {
                    failed_rc = rc;
                    assert_eq!(produced, 0, "error return must zero *out_produced");
                    break;
                }
                total_decoded += produced;
            }
        } else {
            failed_rc = rc;
            assert_eq!(produced, 0);
        }

        assert_eq!(failed_rc, -2, "zstd bomb must fail with -2");
        assert!(
            total_decoded <= (ZSTD_RATIO_CHECK_THRESHOLD as usize) + out_buf.len(),
            "bomb must stop near 1 MiB threshold, decoded {} bytes",
            total_decoded
        );
        assert_eq!(znet_zstd_decoder_finish(handle), -2);
        znet_zstd_decoder_free(handle);
    }

    #[test]
    fn test_ffi_zstd_decoder_truncated_and_unconsumed_input_rejected() {
        // Large enough that feeding into a tiny out_buf leaves unconsumed pending input.
        let original = b"Truncated FFI zstd frame with pending input check! ".repeat(200);
        let compressed = zstd::encode_all(&original[..], 3).unwrap();
        let truncated = &compressed[..compressed.len() - 5];

        let handle = znet_zstd_decoder_new();
        assert!(!handle.is_null());
        let mut out_buf = [0u8; 32];
        let mut produced: usize = 0;
        let rc = znet_zstd_decoder_feed(
            handle,
            truncated.as_ptr(),
            truncated.len(),
            out_buf.as_mut_ptr(),
            out_buf.len(),
            &mut produced,
        );
        assert_eq!(rc, 0);
        // Drain all available output from the truncated input.
        while produced == out_buf.len() {
            produced = 0;
            assert_eq!(
                znet_zstd_decoder_feed(
                    handle,
                    std::ptr::null(),
                    0,
                    out_buf.as_mut_ptr(),
                    out_buf.len(),
                    &mut produced,
                ),
                0
            );
        }
        assert_eq!(
            znet_zstd_decoder_finish(handle),
            -2,
            "truncated zstd frame must be rejected on finish"
        );
        znet_zstd_decoder_free(handle);
    }

    #[test]
    fn test_streaming_decompress_deflate_bomb_rejected_and_sticky() {
        use flate2::write::ZlibEncoder;
        // 2 MiB of zeros compresses to ~2 KiB (> 900x expansion ratio, well above 100x).
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(&vec![0u8; 2 * 1024 * 1024]).unwrap();
        let bomb = encoder.finish().unwrap();
        assert!(bomb.len() < 4096, "expected tiny bomb, got {} bytes", bomb.len());

        let mut decompressor =
            StreamDecompressor::new("deflate").expect("create deflate decompressor");
        let mut total_emitted = 0usize;
        let err = decompressor
            .feed(&bomb, |chunk| total_emitted += chunk.len())
            .expect_err("deflate bomb must be rejected by expansion ratio guard");
        assert!(
            err.contains("expansion ratio"),
            "unexpected deflate bomb error message: {}",
            err
        );
        assert!(
            total_emitted <= (ZLIB_RATIO_CHECK_THRESHOLD as usize) + 32 * 1024,
            "bomb must be aborted near threshold, emitted {} bytes",
            total_emitted
        );

        // Sticky failure: subsequent feed and finish must also fail.
        let mut valid_enc = ZlibEncoder::new(Vec::new(), Compression::default());
        valid_enc.write_all(b"hello").unwrap();
        let valid = valid_enc.finish().unwrap();
        assert!(
            decompressor.feed(&valid, |_| {}).is_err(),
            "feed after deflate bomb failure must stay failed"
        );
        assert!(
            decompressor.finish(|_| {}).is_err(),
            "finish after deflate bomb failure must stay failed"
        );
    }

    #[test]
    fn test_streaming_zlib_decoder_max_decoded_bytes_cap_latches_failed() {
        use flate2::write::ZlibEncoder;
        let payload = vec![b'A'; 128 * 1024];
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(&payload).unwrap();
        let compressed = encoder.finish().unwrap();

        let mut dec = StreamingZlibDecoder::with_limits(64 * 1024, 10 * 1024 * 1024, 1_000_000);
        let err = dec
            .feed(&compressed, |_| {})
            .expect_err("output exceeding max_decoded_bytes must fail");
        assert!(
            err.contains("maximum limit"),
            "expected maximum limit error, got: {}",
            err
        );
        assert!(dec.failed);
        assert!(dec.finish(|_| {}).is_err());
    }

    #[test]
    fn test_streaming_zlib_decoder_trailing_bytes_rejected() {
        use flate2::write::ZlibEncoder;
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(b"clean zlib payload").unwrap();
        let compressed = encoder.finish().unwrap();

        // Case 1: trailing bytes in the same feed() chunk after StreamEnd.
        let mut with_trailing = compressed.clone();
        with_trailing.extend_from_slice(&[0xDE, 0xAD]);
        let mut dec1 = StreamDecompressor::new("deflate").expect("create deflate decompressor");
        let err1 = dec1
            .feed(&with_trailing, |_| {})
            .expect_err("trailing bytes in same chunk must fail");
        assert!(
            err1.contains("trailing bytes after zlib stream end"),
            "unexpected error: {}",
            err1
        );
        assert!(dec1.feed(&compressed, |_| {}).is_err(), "failure must be sticky");
        assert!(dec1.finish(|_| {}).is_err(), "finish after failure must stay failed");

        // Case 2: trailing bytes in a subsequent feed() call after StreamEnd.
        let mut dec2 = StreamDecompressor::new("deflate").expect("create deflate decompressor");
        let mut out = Vec::new();
        dec2.feed(&compressed, |s| out.extend_from_slice(s))
            .expect("valid zlib stream must succeed");
        assert_eq!(out, b"clean zlib payload");
        // Empty feed after StreamEnd is still allowed.
        dec2.feed(&[], |_| {}).expect("empty feed after StreamEnd ok");
        let err2 = dec2
            .feed(&[0x01], |_| {})
            .expect_err("non-empty feed after StreamEnd must fail");
        assert!(
            err2.contains("trailing bytes after zlib stream end"),
            "unexpected error: {}",
            err2
        );
        assert!(dec2.finish(|_| {}).is_err(), "finish after trailing-bytes error must fail");
    }

    #[test]
    fn test_decompress_payload_raw_deflate() {
        use flate2::write::DeflateEncoder;
        let original = b"Raw RFC 1951 deflate payload for decompress_payload! ".repeat(20);
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&original).unwrap();
        let compressed = encoder.finish().unwrap();

        let decompressed = decompress_payload("deflate", &compressed)
            .expect("raw deflate payload must decode");
        assert_eq!(decompressed, original);
    }

    #[test]
    fn test_streaming_decompress_raw_deflate_chunks() {
        use flate2::write::DeflateEncoder;
        let original = b"Chunked progressive streaming raw deflate test payload! ".repeat(40);
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&original).unwrap();
        let compressed = encoder.finish().unwrap();
        assert!(
            !is_valid_zlib_header(&compressed[..2]),
            "test fixture must actually be raw (non-zlib) deflate"
        );

        // Split inside the first 2 bytes: 1-byte first feed, 1-byte second
        // feed, then the remainder in odd-sized chunks. Format detection
        // must wait for the second byte.
        let mut decompressor =
            StreamDecompressor::new("deflate").expect("create deflate decompressor");
        let mut output = Vec::new();
        decompressor
            .feed(&compressed[..1], |chunk| output.extend_from_slice(chunk))
            .expect("feed first raw byte");
        decompressor
            .feed(&compressed[1..2], |chunk| output.extend_from_slice(chunk))
            .expect("feed second raw byte");
        for chunk in compressed[2..].chunks(13) {
            decompressor
                .feed(chunk, |decompressed| output.extend_from_slice(decompressed))
                .expect("feed raw deflate chunk");
        }
        decompressor
            .finish(|decompressed| output.extend_from_slice(decompressed))
            .expect("finish raw deflate decompressor");
        assert_eq!(output, original);

        // Byte-at-a-time feeding of the whole raw stream.
        let mut decompressor =
            StreamDecompressor::new("deflate").expect("create deflate decompressor");
        let mut output = Vec::new();
        for chunk in compressed.chunks(1) {
            decompressor
                .feed(chunk, |decompressed| output.extend_from_slice(decompressed))
                .expect("feed raw deflate byte");
        }
        decompressor
            .finish(|decompressed| output.extend_from_slice(decompressed))
            .expect("finish byte-fed raw deflate decompressor");
        assert_eq!(output, original);
    }

    #[test]
    fn test_streaming_decompress_raw_deflate_empty_stream_ok() {
        use flate2::write::DeflateEncoder;
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(b"").unwrap();
        let compressed = encoder.finish().unwrap();

        let mut decompressor =
            StreamDecompressor::new("deflate").expect("create deflate decompressor");
        let mut output = Vec::new();
        for chunk in compressed.chunks(1) {
            decompressor
                .feed(chunk, |decompressed| output.extend_from_slice(decompressed))
                .expect("feed empty raw deflate byte");
        }
        decompressor
            .finish(|decompressed| output.extend_from_slice(decompressed))
            .expect("finish empty raw deflate stream");
        assert!(output.is_empty());
    }

    #[test]
    fn test_streaming_decompress_raw_deflate_truncated_finish_fails() {
        use flate2::write::DeflateEncoder;
        let mut original = Vec::with_capacity(4096);
        let mut x: u32 = 0x9E37_79B9;
        for _ in 0..4096 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            original.push((x & 0xFF) as u8);
        }
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&original).unwrap();
        let compressed = encoder.finish().unwrap();
        assert!(compressed.len() > 250);

        for &cut in &[12usize, 200, compressed.len() - 1] {
            let truncated = &compressed[..cut];
            let mut decompressor =
                StreamDecompressor::new("deflate").expect("create deflate decompressor");
            let mut output = Vec::new();
            for chunk in truncated.chunks(13) {
                decompressor
                    .feed(chunk, |decompressed| output.extend_from_slice(decompressed))
                    .expect("feed truncated raw deflate chunk");
            }
            let err = decompressor
                .finish(|decompressed| output.extend_from_slice(decompressed))
                .expect_err("truncated raw deflate stream must fail finish");
            assert!(
                err.contains("truncated or incomplete stream"),
                "expected truncated error for cut={}, got: {}",
                cut,
                err
            );
        }

        // Fewer than 2 bytes total: buffered for format detection, then
        // rejected as truncated on finish.
        let mut decompressor =
            StreamDecompressor::new("deflate").expect("create deflate decompressor");
        decompressor
            .feed(&compressed[..1], |_| {})
            .expect("single raw byte feed must buffer without error");
        let err = decompressor
            .finish(|_| {})
            .expect_err("single raw byte must fail finish as truncated");
        assert!(
            err.contains("truncated or incomplete stream"),
            "expected truncated error for 1-byte stream, got: {}",
            err
        );
    }

    #[test]
    fn test_streaming_decompress_raw_deflate_corrupt_fails() {
        use flate2::write::DeflateEncoder;
        let original = b"Corruptible raw deflate payload for failure test! ".repeat(40);
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&original).unwrap();
        let compressed = encoder.finish().unwrap();

        let assert_stream_fails = |bytes: &[u8], label: &str| {
            let mut decompressor =
                StreamDecompressor::new("deflate").expect("create deflate decompressor");
            let mut output = Vec::new();
            let failed_in_feed = decompressor
                .feed(bytes, |chunk| output.extend_from_slice(chunk))
                .is_err();
            let failed = failed_in_feed
                || decompressor
                    .finish(|chunk| output.extend_from_slice(chunk))
                    .is_err();
            assert!(failed, "corrupt raw deflate ({}) must fail feed or finish", label);
        };

        // Reserved block type (BTYPE=11) forced into the first block header.
        let mut corrupted = compressed.clone();
        corrupted[0] |= 0b110;
        assert_stream_fails(&corrupted, "reserved BTYPE");

        // Garbage that is not a deflate stream at all (0xFF => BFINAL=1,
        // BTYPE=11 reserved), also raw-detected (CM != 8).
        let garbage = b"\xff\x00\xfe\x01\xde\xad\xbe\xef\x13\x37\xca\xfe\xba\xbe\x42\x99".repeat(8);
        assert_stream_fails(&garbage, "garbage bytes");
    }

    #[test]
    fn test_content_encoding_chain_depth_cap() {
        let payload = b"depth-capped payload";
        let mut five = payload.to_vec();
        for _ in 0..MAX_ENCODING_CHAIN_DEPTH {
            five = gzip_encode(&five);
        }
        let five_header = vec!["gzip"; MAX_ENCODING_CHAIN_DEPTH].join(", ");
        assert!(StreamDecompressor::new(&five_header).is_some());
        assert_eq!(decompress_payload(&five_header, &five).unwrap(), payload);

        let six_header = vec!["gzip"; MAX_ENCODING_CHAIN_DEPTH + 1].join(", ");
        assert!(
            StreamDecompressor::new(&six_header).is_none(),
            "chain depth > MAX_ENCODING_CHAIN_DEPTH must be rejected"
        );
        assert!(
            decompress_payload(&six_header, &five).is_err(),
            "decompress_payload must reject chains deeper than MAX_ENCODING_CHAIN_DEPTH"
        );
    }

    #[test]
    fn test_stream_decompressor_cumulative_bomb_guard_gzip_and_brotli() {
        let zeros = vec![0u8; 64 * 1024];

        // 1. Gzip bomb exceeds 32 KiB limit
        let gz_bomb = gzip_encode(&zeros);
        let mut dec = StreamDecompressor::new_chain_with_limits(&["gzip"], 32 * 1024, 4 * 1024, 10)
            .expect("gzip dec");
        let mut err = dec.feed(&gz_bomb, |_| {}).err();
        if err.is_none() {
            err = dec.finish(|_| {}).err();
        }
        assert!(err.is_some(), "gzip bomb must trigger cumulative bomb guard");

        // 2. Brotli bomb exceeds 32 KiB limit
        let mut br_bomb = Vec::new();
        {
            let mut w = brotli::CompressorWriter::new(&mut br_bomb, 4096, 5, 22);
            w.write_all(&zeros).unwrap();
        }
        let mut dec = StreamDecompressor::new_chain_with_limits(&["br"], 32 * 1024, 4 * 1024, 10)
            .expect("br dec");
        let mut err = dec.feed(&br_bomb, |_| {}).err();
        if err.is_none() {
            err = dec.finish(|_| {}).err();
        }
        assert!(err.is_some(), "brotli bomb must trigger cumulative bomb guard");

        // 3. Chained gzip, gzip bomb triggers cumulative cap
        let double_gz_bomb = gzip_encode(&gz_bomb);
        let mut dec = StreamDecompressor::new_chain_with_limits(
            &["gzip, gzip"],
            32 * 1024,
            4 * 1024,
            10,
        )
        .expect("double gzip dec");
        let mut err = dec.feed(&double_gz_bomb, |_| {}).err();
        if err.is_none() {
            err = dec.finish(|_| {}).err();
        }
        assert!(err.is_some(), "chained gzip,gzip bomb must trigger cumulative bomb guard");
    }

    #[test]
    fn test_stream_decompressor_brotli_truncated_close_error_propagates() {
        let original = b"Brotli truncation regression test payload! ".repeat(64);
        let mut compressed = Vec::new();
        {
            let mut w = brotli::CompressorWriter::new(&mut compressed, 4096, 5, 22);
            w.write_all(&original).unwrap();
        }
        let truncated = &compressed[..compressed.len() / 2];

        let mut dec = StreamDecompressor::new("br").expect("br dec");
        let mut out = Vec::new();
        let feed_res = dec.feed(truncated, |b| out.extend_from_slice(b));
        if feed_res.is_ok() {
            assert!(
                dec.finish(|b| out.extend_from_slice(b)).is_err(),
                "truncated brotli stream must propagate d.close() error in finish()"
            );
        }
    }

    #[test]
    fn test_is_valid_zlib_header_rejects_cinfo_gt_7() {
        assert!(is_valid_zlib_header(&[0x78, 0x9C]));
        // CMF = 0x88 has CM = 8 and CINFO = 8 (> 7); FLG = 0x1C makes (0x881C % 31) == 0.
        assert_eq!((((0x88u16) << 8) | 0x1Cu16) % 31, 0);
        assert!(
            !is_valid_zlib_header(&[0x88, 0x1C]),
            "zlib header with CINFO > 7 must be rejected"
        );
    }

    #[test]
    fn test_feed_pipeline_aborts_immediately_on_downstream_error() {
        // Outer layer is valid zlib wrapping invalid/corrupt inner zlib bytes.
        let mut bad_inner = vec![0x78u8, 0x9c, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        bad_inner.extend_from_slice(&vec![0xAAu8; 64 * 1024]);
        let wrapped = zlib_encode(&bad_inner);

        let mut dec = StreamDecompressor::new("deflate, deflate").expect("chain dec");
        assert!(
            dec.feed(&wrapped, |_| {}).is_err(),
            "downstream deflate error must abort pipeline immediately during feed"
        );
        // Sticky failure: finish() must also fail.
        assert!(dec.finish(|_| {}).is_err());
    }

    #[test]
    fn test_decompress_one_rejects_oversized_identity() {
        let oversized = vec![0u8; (ZSTD_MAX_DECODED_BYTES as usize) + 1];
        assert!(decompress_one("identity", &oversized).is_err());
    }
}
