//! Lean Network Engine - Zero-Copy Rust Protocol Daemon
//! 
//! A single-threaded async I/O engine using compio-driver and BoringSSL/quiche.
//! Exposes C ABI for Zig integration.

use std::ffi::{c_char, c_void, c_uchar};
use std::ptr::null_mut;
use std::slice::{from_raw_parts, from_raw_parts_mut};
use std::collections::HashMap;
use std::io::{Read, Write, ErrorKind, IoSliceMut};
use std::net::ToSocketAddrs;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicBool, AtomicI32, AtomicU32, Ordering};

use std::net::{TcpStream, UdpSocket};
use compio_driver::{AsRawFd, Proactor};
use crate::protocols::tls::{BoringSessionStore, BoringTlsConfig, TlsFingerprintProfile};

/// Cached runtime check for `ZAWRA_NET_DEBUG` or `ZAWRA_DEBUG_LOGS=net|all`.
pub(crate) fn net_debug_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| {
        if std::env::var("ZAWRA_NET_DEBUG")
            .map(|v| !v.is_empty() && v != "0")
            .unwrap_or(false)
        {
            return true;
        }
        std::env::var("ZAWRA_DEBUG_LOGS")
            .map(|v| {
                v.split(',')
                    .map(str::trim)
                    .any(|t| matches!(t, "net" | "all" | "1"))
            })
            .unwrap_or(false)
    })
}

pub mod protocols {
    pub mod http;
    pub mod http3;
    pub mod fetch;
    pub mod early_hints;
    pub mod compression;
    pub mod proxy;
    pub mod webtransport;
    pub mod auth;
    pub mod dns;
    pub mod websocket;
    pub mod quic;
    pub mod tls;
}

pub mod security {
    pub mod dns;
    pub mod ocsp;
}

pub mod monitoring;

use crate::monitoring::NetworkMetrics;

// ============================================================
// Type Definitions
// ============================================================

/// Opaque handle to network engine
pub type NetEngineHandle = *mut c_void;

/// Opaque handle to connection
pub type ConnectionHandle = *mut c_void;

/// Opaque handle for Fetch
pub type FetchHandle = *mut c_void;

/// Opaque handle for Connection (Plan alias)
pub type ConnHandle = *mut c_void;

#[repr(C)]
pub struct FetchOptions {
    pub method: *const c_char,
    pub timeout: u32,
}

/// nsresult constants (match WPE/XPCOM)
const NS_OK: i32 = 0;
const NS_ERROR_FAILURE: i32 = -2147467259i32;

/// Error codes
#[repr(i32)]
#[derive(Debug, Clone, Copy)]
pub enum NetError {
    None = 0,
    InvalidHandle = -1,
    NotConnected = -2,
    IoError = -3,
    TlsError = -4,
    WouldBlock = -5,
    OutOfMemory = -6,
    AlreadyRunning = -7,
}

/// Connection state
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ConnState {
    Closed = 0,
    Connecting = 1,
    Handshaking = 2,
    Connected = 3,
    Closing = 4,
}

/// Maximum buffer size (16KB stack buffer)
pub const MAX_BUFFER_SIZE: usize = 16384;

#[repr(C)]
pub struct BodyRingDescriptor {
    pub buffer_ptr: *mut u8,
    pub capacity: usize,
    pub _pad1: [u8; 64],
    pub head: AtomicU64,
    pub _pad2: [u8; 64],
    pub tail: AtomicU64,
    pub _pad3: [u8; 48],
    pub pause_fd: AtomicI32,
    pub futex_word: AtomicU32,
    pub is_closed: AtomicBool,
}

impl BodyRingDescriptor {
    pub fn available_write(&self) -> usize {
        let head = self.head.load(Ordering::Acquire);
        let tail = self.tail.load(Ordering::Acquire);
        let used = head.wrapping_sub(tail) as usize;
        if used >= self.capacity { 0 } else { self.capacity - used }
    }

    pub fn available_read(&self) -> usize {
        let head = self.head.load(Ordering::Acquire);
        let tail = self.tail.load(Ordering::Acquire);
        head.wrapping_sub(tail) as usize
    }

    pub fn should_stop_reading(&self) -> bool {
        self.available_read() > (self.capacity * 95 / 100)
    }

    pub fn should_resume_reading(&self) -> bool {
        self.available_read() < (self.capacity * 50 / 100)
    }

    pub fn signal_resume(&self) {
        #[cfg(unix)]
        {
            let pfd = self.pause_fd.load(Ordering::Acquire);
            if pfd >= 0 {
                let val: u64 = 1;
                // SAFETY: `pfd` is a non-negative Unix fd (expected to be an eventfd/pipe
                // owned by the caller), and `&val` points to 8 valid initialized bytes.
                unsafe {
                    libc::write(pfd, &val as *const u64 as *const libc::c_void, 8);
                }
            }
        }
        self.futex_word.fetch_add(1, Ordering::Release);
        #[cfg(target_os = "linux")]
        // SAFETY: `&self.futex_word` is a valid, properly aligned 32-bit atomic
        // living for the duration of `&self`; null timeout is valid for FUTEX_WAKE.
        unsafe {
            libc::syscall(
                libc::SYS_futex,
                &self.futex_word as *const AtomicU32,
                libc::FUTEX_WAKE,
                1,
                std::ptr::null::<libc::timespec>(),
            );
        }
    }

    pub fn wait_drain(&self, timeout_ms: i32) {
        #[cfg(target_os = "linux")]
        {
            let pfd = self.pause_fd.load(Ordering::Acquire);
            if pfd >= 0 {
                let mut pfd_poll = libc::pollfd {
                    fd: pfd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: `pfd_poll` is a valid 1-element array referencing a non-negative
                // fd, and `val` is an initialized 8-byte stack buffer for draining the fd.
                unsafe {
                    let rc = libc::poll(&mut pfd_poll, 1, timeout_ms);
                    if rc > 0 && (pfd_poll.revents & libc::POLLIN) != 0 {
                        let mut val: u64 = 0;
                        libc::read(pfd, &mut val as *mut u64 as *mut libc::c_void, 8);
                    }
                }
            } else {
                let cur = self.futex_word.load(Ordering::Acquire);
                let nsec = (timeout_ms.max(0) as i64 * 1_000_000).min(10_000_000);
                let ts = libc::timespec {
                    tv_sec: 0,
                    tv_nsec: nsec,
                };
                // SAFETY: `&self.futex_word` is a valid aligned `AtomicU32` for `&self`,
                // and `&ts` points to a valid non-negative relative `timespec`.
                unsafe {
                    libc::syscall(
                        libc::SYS_futex,
                        &self.futex_word as *const AtomicU32,
                        libc::FUTEX_WAIT,
                        cur,
                        &ts,
                    );
                }
            }
        }
        #[cfg(all(unix, not(target_os = "linux")))]
        {
            let pfd = self.pause_fd.load(Ordering::Acquire);
            if pfd >= 0 {
                let mut pfd_poll = libc::pollfd {
                    fd: pfd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: `pfd_poll` is a valid 1-element array referencing a non-negative
                // fd, and `val` is an initialized 8-byte stack buffer for draining the fd.
                unsafe {
                    let rc = libc::poll(&mut pfd_poll, 1, timeout_ms);
                    if rc > 0 && (pfd_poll.revents & libc::POLLIN) != 0 {
                        let mut val: u64 = 0;
                        libc::read(pfd, &mut val as *mut u64 as *mut libc::c_void, 8);
                    }
                }
            } else {
                let cur = self.futex_word.load(Ordering::Acquire);
                let wait_ms = timeout_ms.clamp(0, 10) as u64;
                if wait_ms > 0 && self.futex_word.load(Ordering::Acquire) == cur {
                    std::thread::sleep(std::time::Duration::from_millis(wait_ms));
                }
            }
        }
        #[cfg(not(unix))]
        {
            let cur = self.futex_word.load(Ordering::Acquire);
            let wait_ms = timeout_ms.clamp(0, 10) as u64;
            if wait_ms > 0 && self.futex_word.load(Ordering::Acquire) == cur {
                std::thread::sleep(std::time::Duration::from_millis(wait_ms));
            }
        }
    }

    pub fn write_slice(&self, data: &[u8]) -> usize {
        let avail = self.available_write();
        let to_write = data.len().min(avail);
        if to_write == 0 {
            return 0;
        }
        let head = self.head.load(Ordering::Acquire);
        let head_idx = (head % self.capacity as u64) as usize;
        let first_chunk = to_write.min(self.capacity - head_idx);
        let second_chunk = to_write - first_chunk;

        unsafe {
            std::ptr::copy_nonoverlapping(data.as_ptr(), self.buffer_ptr.add(head_idx), first_chunk);
            if second_chunk > 0 {
                std::ptr::copy_nonoverlapping(data.as_ptr().add(first_chunk), self.buffer_ptr, second_chunk);
            }
        }
        self.head.fetch_add(to_write as u64, Ordering::Release);
        to_write
    }
}

/// Write an entire slice into a `BodyRingDescriptor`, waiting for the consumer to
/// drain in bounded 5 ms intervals when the ring fills up, and stopping early if
/// the ring is closed.
pub fn write_all_to_ring(ring: &BodyRingDescriptor, data: &[u8]) {
    let mut offset = 0;
    while offset < data.len() && !ring.is_closed.load(Ordering::Acquire) {
        let written = ring.write_slice(&data[offset..]);
        offset += written;
        if offset < data.len() {
            ring.wait_drain(5);
        }
    }
}

// ============================================================
// State Machines
// ============================================================

/// Connection context
struct Connection {
    stream: TcpStream,
    #[allow(dead_code)]
    state: ConnState,
    is_paused: bool,
    #[allow(dead_code)]
    write_buf: [u8; MAX_BUFFER_SIZE],
    host: String,
    #[allow(dead_code)]
    port: u16,
    tlsconn: Option<crate::protocols::tls::BoringTcpStream>,
}

impl Connection {
    fn new(stream: TcpStream, host: String, port: u16) -> Self {
        Self {
            stream,
            state: ConnState::Connecting,
            is_paused: false,
            write_buf: [0u8; MAX_BUFFER_SIZE],
            host,
            port,
            tlsconn: None,
        }
    }
}

/// Opaque handle to a standalone TLS connection (used by the Zig `z_tls`
/// module for DNS-over-TLS and other direct TLS consumers).
pub type TlsHandle = *mut c_void;

/// Standalone TLS connection state. Owns a blocking `std::net::TcpStream`
/// and a BoringSSL `SslStream`. The TcpStream is intentionally
/// blocking because DNS-over-TLS and other direct TLS users are
/// low-throughput, latency-tolerant, and benefit from a simpler API.
pub struct TlsState {
    tls: crate::protocols::tls::BoringTcpStream,
    #[allow(dead_code)]
    host: String,
    #[allow(dead_code)]
    port: u16,
    is_closed: bool,
}

impl TlsState {
    fn new(host: String, port: u16, config: Arc<BoringTlsConfig>) -> Result<Self, NetError> {
        let addrs = match format!("{}:{}", host, port).to_socket_addrs() {
            Ok(a) => a,
            Err(_) => return Err(NetError::IoError),
        };

        let mut stream = None;
        for addr in addrs {
            if let Ok(s) = std::net::TcpStream::connect(addr) {
                stream = Some(s);
                break;
            }
        }
        let stream = match stream {
            Some(s) => s,
            None => return Err(NetError::IoError),
        };
        let _ = stream.set_nodelay(true);

        let tls = config
            .connect_blocking(&host, stream, Some(b"\x02h2\x08http/1.1"))
            .map_err(|_| NetError::TlsError)?;

        Ok(Self {
            tls,
            host,
            port,
            is_closed: false,
        })
    }
}

/// Interior-mutable state protected by a `Mutex` so every FFI entrypoint can
/// borrow `&NetEngine` without creating aliasing `&mut NetEngine` references.
struct NetEngineState {
    proactor: Proactor,
    connections: HashMap<usize, Connection>,
    next_tls_id: usize,
    tls_states: HashMap<usize, Box<TlsState>>,
    next_conn_id: usize,
    body_rings: HashMap<u64, *mut BodyRingDescriptor>,
    conn_body_rings: HashMap<usize, u64>,
    quic_conns: HashMap<usize, crate::protocols::http3::QuicHandshakeState>,
    next_quic_id: usize,
}

/// Network engine state
pub struct NetEngine {
    state: std::sync::Mutex<NetEngineState>,
    tls_config: Arc<BoringTlsConfig>,
    pub http_engine: protocols::http::client::HttpClientEngine,
    metrics: NetworkMetrics,
    pub last_error: std::sync::Mutex<Option<String>>,
}

/// Helper to parse PEM certificates from a file on disk (e.g. system CA bundle).
impl NetEngine {
    fn new() -> Result<Self, NetError> {
        let proactor = Proactor::new().map_err(|e| {
            eprintln!("[z-net] Proactor::new failed: {:?}", e);
            NetError::IoError
        })?;

        let boring_store = Arc::new(BoringSessionStore::new_default());
        let boring_tls = Arc::new(
            BoringTlsConfig::new(TlsFingerprintProfile::Chrome, boring_store)
                .map_err(|_| NetError::TlsError)?,
        );
        let http_engine = protocols::http::client::HttpClientEngine::new(boring_tls.clone());

        Ok(Self {
            state: std::sync::Mutex::new(NetEngineState {
                proactor,
                connections: HashMap::new(),
                next_tls_id: 1,
                tls_states: HashMap::new(),
                next_conn_id: 1,
                body_rings: HashMap::new(),
                conn_body_rings: HashMap::new(),
                quic_conns: HashMap::new(),
                next_quic_id: 1,
            }),
            tls_config: boring_tls,
            http_engine,
            metrics: NetworkMetrics {
                total_packets_sent: 0,
                total_packets_received: 0,
                packet_loss_rate: 0.0,
                average_latency_ms: 0.0,
                jitter_ms: 0.0,
                throughput_mbps: 0.0,
                connection_quality_score: 100.0,
            },
            last_error: std::sync::Mutex::new(None),
        })
    }

    fn poll(&self, timeout_ms: i32) -> i32 {
        let mut state = match self.state.lock() {
            Ok(s) => s,
            Err(_) => return -1,
        };
        let NetEngineState {
            ref mut proactor,
            ref mut connections,
            ref conn_body_rings,
            ref body_rings,
            ref quic_conns,
            ..
        } = *state;

        if connections.is_empty() && quic_conns.is_empty() {
            return 0;
        }

        // 1. Check for paused connections that can be resumed (Low Watermark: 50%)
        for (conn_id, &ring_id) in conn_body_rings.iter() {
            if let Some(conn) = connections.get_mut(conn_id) {
                if conn.is_paused {
                    if let Some(&ring_ptr) = body_rings.get(&ring_id) {
                        let ring = unsafe { &*ring_ptr };
                        let available_read = ring.head.load(Ordering::Acquire).wrapping_sub(ring.tail.load(Ordering::Acquire)) as usize;
                        if available_read < (ring.capacity * 50 / 100) {
                            let _ = proactor.attach(conn.stream.as_raw_fd());
                            conn.is_paused = false;
                        }
                    }
                }
            }
        }

        let timeout = if timeout_ms >= 0 {
            Some(std::time::Duration::from_millis(timeout_ms as u64))
        } else {
            None
        };

        match proactor.poll(timeout) {
            Ok(_) => 0,
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => 0,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => -2,
            Err(e) => {
                eprintln!("[z-net] NetEngine::poll fatal proactor error: {}", e);
                -1
            }
        }
    }
}

// ============================================================
// C ABI Exports
// ============================================================

/// Create a new network engine
#[no_mangle]
pub extern "C" fn net_engine_create() -> NetEngineHandle {
    match NetEngine::new() {
        Ok(engine) => Box::into_raw(Box::new(engine)) as NetEngineHandle,
        Err(_) => null_mut(),
    }
}

/// Destroy a network engine
#[no_mangle]
pub extern "C" fn net_engine_destroy(handle: NetEngineHandle) {
    if !handle.is_null() {
        unsafe {
            let _ = Box::from_raw(handle as *mut NetEngine);
        }
    }
}

/// Connect to a host with explicit TLS option (allowing TLS on custom ports like 8443)
#[no_mangle]
pub extern "C" fn net_connect_tls(
    engine_handle: NetEngineHandle,
    host: *const c_char,
    port: u16,
    use_tls: bool,
) -> ConnectionHandle {
    if engine_handle.is_null() || host.is_null() {
        return null_mut();
    }
    
    let engine = unsafe { &*(engine_handle as *const NetEngine) };

    let host_str = unsafe {
        std::ffi::CStr::from_ptr(host)
            .to_string_lossy()
            .into_owned()
    };

    let addr_str = format!("{}:{}", host_str, port);
    let addrs = match addr_str.to_socket_addrs() {
        Ok(a) => a,
        Err(_) => return null_mut(),
    };

    let mut stream = None;
    for addr in addrs {
        if let Ok(s) = TcpStream::connect(addr) {
            stream = Some(s);
            break;
        }
    }

    let stream = match stream {
        Some(s) => s,
        None => return null_mut(),
    };

    // Enable TCP_NODELAY to avoid 40ms stall
    let _ = stream.set_nodelay(true);

    let mut conn = Connection::new(stream, host_str, port);

    // Initialize TLS if explicitly requested — fail closed instead of downgrading to plaintext.
    if use_tls {
        let cloned = match conn.stream.try_clone() {
            Ok(s) => s,
            Err(_) => return null_mut(),
        };
        let tls = match engine.tls_config.connect_blocking(&conn.host, cloned, Some(b"\x02h2\x08http/1.1")) {
            Ok(t) => t,
            Err(_) => return null_mut(),
        };
        conn.tlsconn = Some(tls);
    }

    let mut state = match engine.state.lock() {
        Ok(s) => s,
        Err(_) => return null_mut(),
    };
    if state.proactor.attach(conn.stream.as_raw_fd()).is_err() {
        return null_mut();
    }
    let conn_id = state.next_conn_id;
    state.next_conn_id += 1;
    state.connections.insert(conn_id, conn);
    conn_id as ConnectionHandle
}

/// Connect to a host (defaults to TLS if port == 443)
#[no_mangle]
pub extern "C" fn net_connect(
    engine_handle: NetEngineHandle,
    host: *const c_char,
    port: u16,
) -> ConnectionHandle {
    net_connect_tls(engine_handle, host, port, port == 443)
}

/// Query the ALPN protocol negotiated on a connection (e.g. "h2", "http/1.1", or empty if none)
#[no_mangle]
pub extern "C" fn net_conn_alpn_protocol(
    engine_handle: NetEngineHandle,
    conn_handle: ConnectionHandle,
    out_buf: *mut u8,
    out_buf_len: usize,
    out_actual_len: *mut usize,
) -> i32 {
    if engine_handle.is_null() || conn_handle.is_null() || out_buf.is_null() || out_actual_len.is_null() {
        return NS_ERROR_FAILURE;
    }
    let engine = unsafe { &*(engine_handle as *const NetEngine) };
    let conn_id = conn_handle as usize;
    let state = match engine.state.lock() {
        Ok(s) => s,
        Err(_) => return NS_ERROR_FAILURE,
    };
    if let Some(conn) = state.connections.get(&conn_id) {
        if let Some(ref tls) = conn.tlsconn {
            if let Some(alpn) = tls.ssl().selected_alpn_protocol() {
                let to_copy = alpn.len().min(out_buf_len);
                unsafe {
                    std::ptr::copy_nonoverlapping(alpn.as_ptr(), out_buf, to_copy);
                    *out_actual_len = to_copy;
                }
                return NS_OK;
            }
        }
    }
    unsafe { *out_actual_len = 0; }
    NS_OK
}

/// Close a connection
#[no_mangle]
pub extern "C" fn net_close(engine_handle: NetEngineHandle, conn_handle: ConnectionHandle) -> i32 {
    if engine_handle.is_null() || conn_handle.is_null() {
        return NS_ERROR_FAILURE;
    }
    
    let engine = unsafe { &*(engine_handle as *const NetEngine) };
    let conn_id = conn_handle as usize;
    let mut state = match engine.state.lock() {
        Ok(s) => s,
        Err(_) => return NS_ERROR_FAILURE,
    };

    if state.connections.remove(&conn_id).is_some() {
        NS_OK
    } else {
        NS_ERROR_FAILURE
    }
}

/// Read data from connection
#[no_mangle]
pub extern "C" fn net_read(
    engine_handle: NetEngineHandle,
    conn_handle: ConnectionHandle,
    buffer: *mut c_uchar,
    buffer_len: usize,
    bytes_read: *mut usize,
) -> i32 {
    if engine_handle.is_null() || conn_handle.is_null() || buffer.is_null() {
        return NS_ERROR_FAILURE;
    }
    
    let engine = unsafe { &*(engine_handle as *const NetEngine) };
    let conn_id = conn_handle as usize;
    let mut state = match engine.state.lock() {
        Ok(s) => s,
        Err(_) => return NS_ERROR_FAILURE,
    };
    let NetEngineState {
        ref mut connections,
        ref conn_body_rings,
        ref body_rings,
        ..
    } = *state;

    // 1. Check if we have a bound BodyRing for zero-copy Pull
    if let Some(&ring_id) = conn_body_rings.get(&conn_id) {
        if let Some(&ring_ptr) = body_rings.get(&ring_id) {
            let ring = unsafe { &*ring_ptr };
            let connection = match connections.get_mut(&conn_id) {
                Some(c) => c,
                None => return NS_ERROR_FAILURE,
            };

            let head = ring.head.load(Ordering::Acquire);
            let tail = ring.tail.load(Ordering::Acquire);
            if head.wrapping_sub(tail) >= ring.capacity as u64 {
                return NS_ERROR_FAILURE;
            }
            let head_idx = (head % ring.capacity as u64) as usize;
            let tail_idx = (tail % ring.capacity as u64) as usize;

            let mut bufs = [IoSliceMut::new(&mut []), IoSliceMut::new(&mut [])];
            let n_bufs = if head_idx >= tail_idx {
                bufs[0] = IoSliceMut::new(unsafe { std::slice::from_raw_parts_mut(ring.buffer_ptr.add(head_idx), ring.capacity - head_idx) });
                bufs[1] = IoSliceMut::new(unsafe { std::slice::from_raw_parts_mut(ring.buffer_ptr, tail_idx) });
                2
            } else {
                bufs[0] = IoSliceMut::new(unsafe { std::slice::from_raw_parts_mut(ring.buffer_ptr.add(head_idx), tail_idx - head_idx) });
                1
            };

            match connection.stream.read_vectored(&mut bufs[..n_bufs]) {
                Ok(0) => return NS_ERROR_FAILURE,
                Ok(n) => {
                    ring.head.fetch_add(n as u64, Ordering::Release);
                    unsafe {
                        if !bytes_read.is_null() {
                            *bytes_read = n;
                        }
                    }

                    // Backpressure: 95% High Watermark
                    let available_read = ring.head.load(Ordering::Acquire).wrapping_sub(ring.tail.load(Ordering::Acquire)) as usize;
                    if available_read > (ring.capacity * 95 / 100) {
                        connection.is_paused = true;
                    }
                    return NS_OK;
                }
                Err(ref e) if e.kind() == ErrorKind::WouldBlock => return NS_ERROR_FAILURE,
                Err(_) => return NS_ERROR_FAILURE,
            }
        }
    }
    
    let connection = match connections.get_mut(&conn_id) {
        Some(c) => c,
        None => return NS_ERROR_FAILURE,
    };

    let dst = unsafe { from_raw_parts_mut(buffer, buffer_len) };
    
    if let Some(ref mut tlsconn) = connection.tlsconn {
        match tlsconn.read(dst) {
            Ok(n) => {
                unsafe {
                    if !bytes_read.is_null() {
                        *bytes_read = n;
                    }
                }
                return NS_OK;
            }
            Err(_) => return NS_ERROR_FAILURE,
        }
    }

    // Non-TLS path
    match connection.stream.read(dst) {
        Ok(n) => {
            unsafe {
                if !bytes_read.is_null() {
                    *bytes_read = n;
                }
            }
            NS_OK
        }
        Err(ref e) if e.kind() == ErrorKind::WouldBlock => NS_ERROR_FAILURE,
        Err(_) => NS_ERROR_FAILURE,
    }
}

/// Write data to connection
#[no_mangle]
pub extern "C" fn net_write(
    engine_handle: NetEngineHandle,
    conn_handle: ConnectionHandle,
    data: *const c_uchar,
    data_len: usize,
    bytes_written: *mut usize,
) -> i32 {
    if engine_handle.is_null() || conn_handle.is_null() || data.is_null() {
        return NS_ERROR_FAILURE;
    }
    
    let engine = unsafe { &*(engine_handle as *const NetEngine) };
    let conn_id = conn_handle as usize;
    let mut state = match engine.state.lock() {
        Ok(s) => s,
        Err(_) => return NS_ERROR_FAILURE,
    };

    let connection = match state.connections.get_mut(&conn_id) {
        Some(c) => c,
        None => return NS_ERROR_FAILURE,
    };
    
    let src = unsafe { from_raw_parts(data, data_len) };
    
    if let Some(ref mut tlsconn) = connection.tlsconn {
        match tlsconn.write(src) {
            Ok(n) => {
                let _ = tlsconn.flush();
                unsafe {
                    if !bytes_written.is_null() {
                        *bytes_written = n;
                    }
                }
                return NS_OK;
            }
            Err(_) => return NS_ERROR_FAILURE,
        }
    }

    // Non-TLS path
    match connection.stream.write(src) {
        Ok(n) => {
            unsafe {
                if !bytes_written.is_null() {
                    *bytes_written = n;
                }
            }
            NS_OK
        }
        Err(ref e) if e.kind() == ErrorKind::WouldBlock => NS_ERROR_FAILURE,
        Err(_) => NS_ERROR_FAILURE,
    }
}

/// Poll for readiness
#[no_mangle]
pub extern "C" fn net_poll(
    engine_handle: NetEngineHandle,
    timeout_ms: i32,
) -> i32 {
    if engine_handle.is_null() {
        return NS_ERROR_FAILURE;
    }
    
    let engine = unsafe { &*(engine_handle as *const NetEngine) };
    engine.poll(timeout_ms)
}

/// Get connection state
#[no_mangle]
pub extern "C" fn net_conn_state(
    _engine_handle: NetEngineHandle,
    conn_handle: ConnectionHandle,
) -> i32 {
    if conn_handle.is_null() {
        return ConnState::Closed as i32;
    }
    // Simplification for the C ABI
    ConnState::Connected as i32
}

// ============================================================
// Plan Extensions
// ============================================================

// ============================================================
// HTTP Client C ABI Interface (High-level Engine API)
// ============================================================

#[repr(C)]
pub struct ZNetHttpRawResponse {
    pub status: u16,
    pub reason: *mut c_char,
    pub header_names: *mut *mut c_char,
    pub header_values: *mut *mut c_char,
    pub header_count: usize,
    pub body_data: *mut u8,
    pub body_len: usize,
}

#[no_mangle]
pub extern "C" fn net_http_execute(
    engine_handle: NetEngineHandle,
    session_id: u64,
    method: *const c_char,
    url: *const c_char,
    header_names: *const *const c_char,
    header_values: *const *const c_char,
    header_count: usize,
    body: *const u8,
    body_len: usize,
    transparent_decompression: bool,
    out_response: *mut *mut ZNetHttpRawResponse,
) -> i32 {
    if engine_handle.is_null() || method.is_null() || url.is_null() || out_response.is_null() {
        return NS_ERROR_FAILURE;
    }
    let engine = unsafe { &*(engine_handle as *const NetEngine) };

    let method_str = unsafe { std::ffi::CStr::from_ptr(method).to_string_lossy().into_owned() };
    let url_str = unsafe { std::ffi::CStr::from_ptr(url).to_string_lossy().into_owned() };

    let mut opts = protocols::http::client::HttpRequestOptions::new(&method_str, &url_str)
        .with_session(session_id);
    opts.transparent_decompression = transparent_decompression;

    if !body.is_null() && body_len > 0 {
        let body_slice = unsafe { std::slice::from_raw_parts(body, body_len) };
        opts.body = Some(body_slice.to_vec());
    }

    if !header_names.is_null() && !header_values.is_null() && header_count > 0 {
        for i in 0..header_count {
            unsafe {
                let name_ptr = *header_names.add(i);
                let val_ptr = *header_values.add(i);
                if !name_ptr.is_null() && !val_ptr.is_null() {
                    let k = std::ffi::CStr::from_ptr(name_ptr).to_string_lossy().into_owned();
                    let v = std::ffi::CStr::from_ptr(val_ptr).to_string_lossy().into_owned();
                    opts.headers.push((k, v));
                }
            }
        }
    }

    match engine.http_engine.execute(&opts) {
        Ok(resp) => {
            let reason_c = std::ffi::CString::new(resp.reason).unwrap_or_default().into_raw();
            let count = resp.headers.len();
            let mut name_ptrs: Vec<*mut c_char> = Vec::with_capacity(count);
            let mut val_ptrs: Vec<*mut c_char> = Vec::with_capacity(count);

            for (k, v) in resp.headers {
                name_ptrs.push(std::ffi::CString::new(k).unwrap_or_default().into_raw());
                val_ptrs.push(std::ffi::CString::new(v).unwrap_or_default().into_raw());
            }

            let mut body_vec = resp.body;
            body_vec.shrink_to_fit();
            let body_len = body_vec.len();
            let body_ptr = if body_len > 0 {
                let p = body_vec.as_mut_ptr();
                std::mem::forget(body_vec);
                p
            } else {
                std::ptr::null_mut()
            };

            name_ptrs.shrink_to_fit();
            val_ptrs.shrink_to_fit();
            let names_slice = name_ptrs.leak();
            let vals_slice = val_ptrs.leak();

            let raw = Box::into_raw(Box::new(ZNetHttpRawResponse {
                status: resp.status,
                reason: reason_c,
                header_names: names_slice.as_mut_ptr(),
                header_values: vals_slice.as_mut_ptr(),
                header_count: count,
                body_data: body_ptr,
                body_len,
            }));

            unsafe {
                *out_response = raw;
            }
            NS_OK
        }
        Err(e) => {
            let err_msg = format!("{}", e);
            eprintln!("[z-net] net_http_execute failed: {}", err_msg);
            if let Ok(mut lock) = engine.last_error.lock() {
                *lock = Some(err_msg);
            }
            NS_ERROR_FAILURE
        }
    }
}

#[no_mangle]
pub extern "C" fn net_http_response_free(response: *mut ZNetHttpRawResponse) {
    if response.is_null() {
        return;
    }
    unsafe {
        let resp = Box::from_raw(response);
        if !resp.reason.is_null() {
            let _ = std::ffi::CString::from_raw(resp.reason);
        }
        if !resp.header_names.is_null() && !resp.header_values.is_null() {
            let names = Vec::from_raw_parts(resp.header_names, resp.header_count, resp.header_count);
            let values = Vec::from_raw_parts(resp.header_values, resp.header_count, resp.header_count);
            for p in names {
                if !p.is_null() {
                    let _ = std::ffi::CString::from_raw(p);
                }
            }
            for p in values {
                if !p.is_null() {
                    let _ = std::ffi::CString::from_raw(p);
                }
            }
        }
        if !resp.body_data.is_null() && resp.body_len > 0 {
            let _ = Vec::from_raw_parts(resp.body_data, resp.body_len, resp.body_len);
        }
    }
}

#[no_mangle]
pub extern "C" fn net_pool_clear_session(engine_handle: NetEngineHandle, session_id: u64) -> i32 {
    if engine_handle.is_null() {
        return NS_ERROR_FAILURE;
    }
    let engine = unsafe { &*(engine_handle as *const NetEngine) };
    engine.http_engine.clear_session(session_id);
    NS_OK
}

/// Configure per-session proxy override.
/// mode: 0 = Default (clear override, fall back to global/env),
///       1 = NoProxy (force Direct, ignoring global/env),
///       2 = Custom (http_proxy / https_proxy / no_proxy),
///       3 = Auto (PAC script).
#[no_mangle]
pub extern "C" fn net_session_set_proxy(
    engine_handle: NetEngineHandle,
    session_id: u64,
    mode: i32,
    http_proxy: *const c_char,
    https_proxy: *const c_char,
    no_proxy: *const c_char,
    pac_script: *const c_char,
) -> i32 {
    if engine_handle.is_null() {
        return NS_ERROR_FAILURE;
    }
    let engine = unsafe { &*(engine_handle as *const NetEngine) };
    let opt_str = |ptr: *const c_char| -> Option<String> {
        if ptr.is_null() {
            return None;
        }
        unsafe { std::ffi::CStr::from_ptr(ptr) }
            .to_str()
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };

    match mode {
        0 => {
            engine.http_engine.clear_session_proxy(session_id);
            NS_OK
        }
        1 => {
            engine.http_engine.set_session_proxy(session_id, None);
            NS_OK
        }
        2 | 3 => {
            let http_rule = opt_str(http_proxy)
                .and_then(|s| protocols::proxy::parse_proxy_str(&s, protocols::proxy::ProxyScheme::Http));
            let https_rule = opt_str(https_proxy)
                .and_then(|s| protocols::proxy::parse_proxy_str(&s, protocols::proxy::ProxyScheme::Http))
                .or_else(|| http_rule.clone());
            let no_proxy_list = opt_str(no_proxy)
                .map(|s| {
                    s.split(',')
                        .map(|h| h.trim().to_string())
                        .filter(|h| !h.is_empty())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let pac = if mode == 3 { opt_str(pac_script) } else { None };
            let cfg = protocols::proxy::ProxyConfig {
                http_proxy: http_rule,
                https_proxy: https_rule,
                no_proxy: no_proxy_list,
                pac_script: pac,
            };
            engine.http_engine.set_session_proxy(session_id, Some(cfg));
            NS_OK
        }
        _ => NS_ERROR_FAILURE,
    }
}

/// Remove any per-session proxy override, reverting the session to global/env proxy settings.
#[no_mangle]
pub extern "C" fn net_session_clear_proxy(engine_handle: NetEngineHandle, session_id: u64) -> i32 {
    if engine_handle.is_null() {
        return NS_ERROR_FAILURE;
    }
    let engine = unsafe { &*(engine_handle as *const NetEngine) };
    engine.http_engine.clear_session_proxy(session_id);
    NS_OK
}

#[repr(C)]
pub struct ZNetHttpStreamCallbacks {
    pub user_data: *mut c_void,
    pub on_headers: Option<extern "C" fn(status: u16, reason: *const c_char, header_count: usize, header_names: *const *const c_char, header_values: *const *const c_char, user_data: *mut c_void)>,
    pub on_data: Option<extern "C" fn(chunk: *const u8, chunk_len: usize, user_data: *mut c_void)>,
    pub on_complete: Option<extern "C" fn(keep_alive: bool, user_data: *mut c_void)>,
    pub is_cancelled: Option<extern "C" fn(user_data: *mut c_void) -> bool>,
}

#[no_mangle]
pub extern "C" fn net_get_last_error(
    engine_handle: NetEngineHandle,
    out_buf: *mut c_char,
    max_len: usize,
) -> i32 {
    if engine_handle.is_null() || out_buf.is_null() || max_len == 0 {
        return NS_ERROR_FAILURE;
    }
    let engine = unsafe { &*(engine_handle as *const NetEngine) };
    if let Ok(lock) = engine.last_error.lock() {
        if let Some(ref err) = *lock {
            let bytes = err.as_bytes();
            let copy_len = std::cmp::min(bytes.len(), max_len - 1);
            unsafe {
                std::ptr::copy_nonoverlapping(bytes.as_ptr() as *const c_char, out_buf, copy_len);
                *out_buf.add(copy_len) = 0;
            }
            return NS_OK;
        }
    }
    unsafe {
        *out_buf = 0;
    }
    NS_OK
}

/// Enable or disable `z-net`'s internal `CookieJar` management.
/// When disabled (`false`), `z-net` passes caller `Cookie` headers untouched and
/// skips writing `Set-Cookie` headers into its internal `CookieJar`, while still
/// forwarding all `Set-Cookie` headers to `on_headers` callbacks (e.g. for WebKit's
/// `NetworkStorageSession` to manage cookies exclusively).
#[no_mangle]
pub extern "C" fn net_engine_set_manage_cookies(engine_handle: NetEngineHandle, enabled: bool) {
    if engine_handle.is_null() {
        return;
    }
    let engine = unsafe { &*(engine_handle as *const NetEngine) };
    engine.http_engine.manage_cookies.store(enabled, std::sync::atomic::Ordering::Relaxed);
}

#[no_mangle]
pub extern "C" fn net_http_execute_streaming(
    engine_handle: NetEngineHandle,
    session_id: u64,
    method: *const c_char,
    url: *const c_char,
    header_names: *const *const c_char,
    header_values: *const *const c_char,
    header_count: usize,
    body: *const u8,
    body_len: usize,
    body_ring_id: u64,
    callbacks: *const ZNetHttpStreamCallbacks,
) -> i32 {
    if engine_handle.is_null() || method.is_null() || url.is_null() || callbacks.is_null() {
        return NS_ERROR_FAILURE;
    }
    let engine = unsafe { &*(engine_handle as *const NetEngine) };
    let cb = unsafe { &*callbacks };

    let method_str = unsafe { std::ffi::CStr::from_ptr(method).to_string_lossy().into_owned() };
    let url_str = unsafe { std::ffi::CStr::from_ptr(url).to_string_lossy().into_owned() };

    let mut opts = protocols::http::client::HttpRequestOptions::new(&method_str, &url_str)
        .with_session(session_id);

    if !body.is_null() && body_len > 0 {
        let body_slice = unsafe { std::slice::from_raw_parts(body, body_len) };
        opts.body = Some(body_slice.to_vec());
    }

    if !header_names.is_null() && !header_values.is_null() && header_count > 0 {
        for i in 0..header_count {
            unsafe {
                let name_ptr = *header_names.add(i);
                let val_ptr = *header_values.add(i);
                if !name_ptr.is_null() && !val_ptr.is_null() {
                    let k = std::ffi::CStr::from_ptr(name_ptr).to_string_lossy().into_owned();
                    let v = std::ffi::CStr::from_ptr(val_ptr).to_string_lossy().into_owned();
                    opts.headers.push((k, v));
                }
            }
        }
    }

    let ring_opt = if body_ring_id > 0 {
        engine
            .state
            .lock()
            .ok()
            .and_then(|st| st.body_rings.get(&body_ring_id).copied())
            .map(|ptr| unsafe { &*ptr })
    } else {
        None
    };

    let user_data = cb.user_data;
    let on_headers_fn = cb.on_headers;
    let on_data_fn = cb.on_data;
    let on_complete_fn = cb.on_complete;
    let is_cancelled_fn = cb.is_cancelled;

    let res = engine.http_engine.execute_streaming_with_cancel(
        &opts,
        ring_opt,
        |status, reason, headers| {
            if let Some(f) = on_headers_fn {
                let reason_c = std::ffi::CString::new(reason).unwrap_or_default();
                let count = headers.len();
                let mut name_cstrings = Vec::with_capacity(count);
                let mut val_cstrings = Vec::with_capacity(count);
                let mut name_ptrs = Vec::with_capacity(count);
                let mut val_ptrs = Vec::with_capacity(count);

                for (k, v) in headers {
                    let c_k = std::ffi::CString::new(k.as_str()).unwrap_or_default();
                    let c_v = std::ffi::CString::new(v.as_str()).unwrap_or_default();
                    name_ptrs.push(c_k.as_ptr());
                    val_ptrs.push(c_v.as_ptr());
                    name_cstrings.push(c_k);
                    val_cstrings.push(c_v);
                }

                f(
                    status,
                    reason_c.as_ptr(),
                    count,
                    name_ptrs.as_ptr(),
                    val_ptrs.as_ptr(),
                    user_data,
                );
            }
        },
        |chunk| {
            if let Some(f) = on_data_fn {
                f(chunk.as_ptr(), chunk.len(), user_data);
            }
        },
        |keep_alive| {
            if let Some(f) = on_complete_fn {
                f(keep_alive, user_data);
            }
        },
        || {
            if let Some(f) = is_cancelled_fn {
                f(user_data)
            } else {
                false
            }
        },
    );

    match res {
        Ok(_) => NS_OK,
        Err(e) => {
            let err_msg = format!("{}", e);
            eprintln!("[z-net] net_http_execute_streaming failed: {}", err_msg);
            if let Ok(mut lock) = engine.last_error.lock() {
                *lock = Some(err_msg);
            }
            NS_ERROR_FAILURE
        }
    }
}

#[no_mangle]
pub extern "C" fn net_cookie_jar_store(
    engine_handle: NetEngineHandle,
    session_id: u64,
    url: *const c_char,
    set_cookie_str: *const c_char,
) -> i32 {
    if engine_handle.is_null() || url.is_null() || set_cookie_str.is_null() {
        return NS_ERROR_FAILURE;
    }
    let engine = unsafe { &*(engine_handle as *const NetEngine) };
    let url_str = unsafe { std::ffi::CStr::from_ptr(url).to_string_lossy() };
    let cookie_str = unsafe { std::ffi::CStr::from_ptr(set_cookie_str).to_string_lossy() };

    let parsed_url = match url::Url::parse(&url_str) {
        Ok(u) => u,
        Err(_) => return NS_ERROR_FAILURE,
    };

    if engine.http_engine.cookie_jar.process_set_cookie(session_id, &parsed_url, &cookie_str) {
        NS_OK
    } else {
        NS_ERROR_FAILURE
    }
}

#[no_mangle]
pub extern "C" fn net_cookie_jar_get_header(
    engine_handle: NetEngineHandle,
    session_id: u64,
    url: *const c_char,
    out_buf: *mut c_char,
    max_len: usize,
) -> i32 {
    if engine_handle.is_null() || url.is_null() || out_buf.is_null() || max_len == 0 {
        return NS_ERROR_FAILURE;
    }
    let engine = unsafe { &*(engine_handle as *const NetEngine) };
    let url_str = unsafe { std::ffi::CStr::from_ptr(url).to_string_lossy() };

    let parsed_url = match url::Url::parse(&url_str) {
        Ok(u) => u,
        Err(_) => return NS_ERROR_FAILURE,
    };

    if let Some(header_val) = engine.http_engine.cookie_jar.get_cookie_header(session_id, &parsed_url) {
        let bytes = header_val.as_bytes();
        let copy_len = bytes.len().min(max_len - 1);
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), out_buf as *mut u8, copy_len);
            *out_buf.add(copy_len) = 0;
        }
        NS_OK
    } else {
        unsafe {
            *out_buf = 0;
        }
        NS_OK
    }
}

#[no_mangle]
pub extern "C" fn net_cookie_jar_clear(
    engine_handle: NetEngineHandle,
    session_id: u64,
) {
    if !engine_handle.is_null() {
        let engine = unsafe { &*(engine_handle as *const NetEngine) };
        engine.http_engine.cookie_jar.clear_session(session_id);
    }
}

#[no_mangle]
pub extern "C" fn net_fetch_create(_url: *const c_char, _options: *const FetchOptions) -> FetchHandle {
    // Scaffolding implementation
    null_mut()
}

#[no_mangle]
pub extern "C" fn net_http3_connect(
    engine_handle: NetEngineHandle,
    host: *const c_char,
    port: u16,
) -> ConnHandle {
    if engine_handle.is_null() || host.is_null() {
        return null_mut();
    }

    let engine = unsafe { &*(engine_handle as *const NetEngine) };

    let host_str = unsafe {
        let cstr = std::ffi::CStr::from_ptr(host);
        cstr.to_string_lossy().into_owned()
    };

    let addr_str = format!("{}:{}", host_str, port);
    let addrs = match addr_str.to_socket_addrs() {
        Ok(a) => a,
        Err(_) => return null_mut(),
    };

    let server_addr = match addrs.into_iter().next() {
        Some(a) => a,
        None => return null_mut(),
    };

    // HTTP/3 (QUIC) requires a UDP socket.
    let socket = match std::net::UdpSocket::bind("0.0.0.0:0") {
        Ok(s) => s,
        Err(_) => return null_mut(),
    };

    if socket.set_nonblocking(true).is_err() {
        return null_mut();
    }

    let quic_state = match crate::protocols::http3::QuicHandshakeState::connect_with_socket(
        socket,
        server_addr,
        &host_str,
        &engine.tls_config,
    ) {
        Ok(s) => s,
        Err(_) => return null_mut(),
    };

    let mut state = match engine.state.lock() {
        Ok(s) => s,
        Err(_) => return null_mut(),
    };
    if state.proactor.attach(quic_state.socket.as_raw_fd()).is_err() {
        return null_mut();
    }
    let conn_id = state.next_quic_id;
    state.next_quic_id += 1;
    state.quic_conns.insert(conn_id, quic_state);

    conn_id as ConnHandle
}

#[no_mangle]
pub extern "C" fn net_body_ring_register(
    engine_handle: NetEngineHandle,
    id: u64,
    ptr: *mut BodyRingDescriptor,
) -> i32 {
    if engine_handle.is_null() {
        return NS_ERROR_FAILURE;
    }
    let engine = unsafe { &*(engine_handle as *const NetEngine) };
    let mut state = match engine.state.lock() {
        Ok(s) => s,
        Err(_) => return NS_ERROR_FAILURE,
    };
    state.body_rings.insert(id, ptr);
    0
}

#[no_mangle]
pub extern "C" fn net_body_ring_unregister(engine_handle: NetEngineHandle, id: u64) -> i32 {
    if engine_handle.is_null() {
        return NS_ERROR_FAILURE;
    }
    let engine = unsafe { &*(engine_handle as *const NetEngine) };
    let mut state = match engine.state.lock() {
        Ok(s) => s,
        Err(_) => return NS_ERROR_FAILURE,
    };
    state.body_rings.remove(&id);
    0
}

#[no_mangle]
pub extern "C" fn net_conn_bind_body_ring(
    engine_handle: NetEngineHandle,
    conn_handle: ConnectionHandle,
    id: u64,
) -> i32 {
    if engine_handle.is_null() || conn_handle.is_null() {
        return NS_ERROR_FAILURE;
    }
    let engine = unsafe { &*(engine_handle as *const NetEngine) };
    let conn_id = conn_handle as usize;
    let mut state = match engine.state.lock() {
        Ok(s) => s,
        Err(_) => return NS_ERROR_FAILURE,
    };
    state.conn_body_rings.insert(conn_id, id);
    0
}

#[no_mangle]
pub extern "C" fn net_get_metrics(engine_handle: NetEngineHandle) -> *const NetworkMetrics {
    if engine_handle.is_null() {
        return std::ptr::null();
    }

    let engine = unsafe { &*(engine_handle as *const NetEngine) };
    &engine.metrics as *const NetworkMetrics
}

// ============================================================
// Standalone TLS FFI (consumed by Zig `z_tls`)
// ============================================================
//
// The standalone TLS surface lets the Zig `z_tls` module obtain a
// BoringSSL-backed TLS connection without owning a TcpStream directly.
// Each `TlsHandle` is registered in the engine's `tls_states` map and
// cleaned up by `net_tls_close`.
//
// All call sites are synchronous and blocking; the underlying
// `std::net::TcpStream` is created in `TlsState::new` and is fully
// owned by the TlsState. This is appropriate for DNS-over-TLS and
// other direct TLS consumers that are latency-tolerant and
// low-throughput.

/// Create a new standalone TLS connection and drive the BoringSSL
/// handshake to completion. Returns a heap-allocated opaque handle
/// that the caller must release with `net_tls_close`.
#[no_mangle]
pub extern "C" fn net_tls_create(
    engine_handle: NetEngineHandle,
    host: *const c_char,
    port: u16,
) -> TlsHandle {
    if engine_handle.is_null() || host.is_null() {
        return null_mut();
    }
    let engine = unsafe { &*(engine_handle as *const NetEngine) };

    let host_str = unsafe {
        match std::ffi::CStr::from_ptr(host).to_str() {
            Ok(s) => s.to_owned(),
            Err(_) => return null_mut(),
        }
    };

    let tls_state = match TlsState::new(host_str, port, engine.tls_config.clone()) {
        Ok(s) => s,
        Err(_) => return null_mut(),
    };

    let mut state = match engine.state.lock() {
        Ok(s) => s,
        Err(_) => return null_mut(),
    };
    let tls_id = state.next_tls_id;
    state.next_tls_id += 1;
    state.tls_states.insert(tls_id, Box::new(tls_state));

    tls_id as TlsHandle
}

/// Read plaintext from a TLS connection.
#[no_mangle]
pub extern "C" fn net_tls_read(
    engine_handle: NetEngineHandle,
    tls_handle: TlsHandle,
    buffer: *mut c_uchar,
    buffer_len: usize,
    bytes_read: *mut usize,
) -> i32 {
    if engine_handle.is_null() || tls_handle.is_null() || buffer.is_null() {
        return NS_ERROR_FAILURE;
    }
    let engine = unsafe { &*(engine_handle as *const NetEngine) };
    let tls_id = tls_handle as usize;
    let mut eng_state = match engine.state.lock() {
        Ok(s) => s,
        Err(_) => return NS_ERROR_FAILURE,
    };
    let state = match eng_state.tls_states.get_mut(&tls_id) {
        Some(s) => s,
        None => return NS_ERROR_FAILURE,
    };
    if state.is_closed {
        return NS_ERROR_FAILURE;
    }
    let dst = unsafe { from_raw_parts_mut(buffer, buffer_len) };
    match state.tls.read(dst) {
        Ok(n) => {
            unsafe {
                if !bytes_read.is_null() {
                    *bytes_read = n;
                }
            }
            NS_OK
        }
        Err(_) => NS_ERROR_FAILURE,
    }
}

/// Write plaintext into a TLS connection.
#[no_mangle]
pub extern "C" fn net_tls_write(
    engine_handle: NetEngineHandle,
    tls_handle: TlsHandle,
    data: *const c_uchar,
    data_len: usize,
    bytes_written: *mut usize,
) -> i32 {
    if engine_handle.is_null() || tls_handle.is_null() || data.is_null() {
        return NS_ERROR_FAILURE;
    }
    let engine = unsafe { &*(engine_handle as *const NetEngine) };
    let tls_id = tls_handle as usize;
    let mut eng_state = match engine.state.lock() {
        Ok(s) => s,
        Err(_) => return NS_ERROR_FAILURE,
    };
    let state = match eng_state.tls_states.get_mut(&tls_id) {
        Some(s) => s,
        None => return NS_ERROR_FAILURE,
    };
    if state.is_closed {
        return NS_ERROR_FAILURE;
    }
    let src = unsafe { from_raw_parts(data, data_len) };
    match state.tls.write(src) {
        Ok(n) => {
            let _ = state.tls.flush();
            unsafe {
                if !bytes_written.is_null() {
                    *bytes_written = n;
                }
            }
            NS_OK
        }
        Err(_) => NS_ERROR_FAILURE,
    }
}

/// Return the negotiated TLS protocol version as a 16-bit wire code (0x0303 = TLS 1.2, 0x0304 = TLS 1.3).
#[no_mangle]
pub extern "C" fn net_tls_protocol_version(
    engine_handle: NetEngineHandle,
    tls_handle: TlsHandle,
) -> u16 {
    if engine_handle.is_null() || tls_handle.is_null() {
        return 0;
    }
    let engine = unsafe { &*(engine_handle as *const NetEngine) };
    let tls_id = tls_handle as usize;
    let eng_state = match engine.state.lock() {
        Ok(s) => s,
        Err(_) => return 0,
    };
    let state = match eng_state.tls_states.get(&tls_id) {
        Some(s) => s,
        None => return 0,
    };
    crate::protocols::tls::tls_version_wire(&state.tls)
}

/// Returns BoringSSL verification result after the handshake.
#[no_mangle]
pub extern "C" fn net_tls_verify_result(
    engine_handle: NetEngineHandle,
    tls_handle: TlsHandle,
) -> TlsVerifyResult {
    if engine_handle.is_null() || tls_handle.is_null() {
        return TlsVerifyResult::Rejected;
    }
    let engine = unsafe { &*(engine_handle as *const NetEngine) };
    let tls_id = tls_handle as usize;
    let eng_state = match engine.state.lock() {
        Ok(s) => s,
        Err(_) => return TlsVerifyResult::Rejected,
    };
    let state = match eng_state.tls_states.get(&tls_id) {
        Some(s) => s,
        None => return TlsVerifyResult::Rejected,
    };
    if state.tls.ssl().verify_result().is_ok() {
        TlsVerifyResult::Accepted
    } else {
        TlsVerifyResult::Rejected
    }
}

/// Copy the leaf peer certificate (DER bytes) into `out`.
#[no_mangle]
pub extern "C" fn net_tls_peer_certificate(
    engine_handle: NetEngineHandle,
    tls_handle: TlsHandle,
    out: *mut c_uchar,
    out_len: usize,
) -> i32 {
    if engine_handle.is_null() || tls_handle.is_null() || out.is_null() || out_len == 0 {
        return -1;
    }
    let engine = unsafe { &*(engine_handle as *const NetEngine) };
    let tls_id = tls_handle as usize;
    let eng_state = match engine.state.lock() {
        Ok(s) => s,
        Err(_) => return -1,
    };
    let state = match eng_state.tls_states.get(&tls_id) {
        Some(s) => s,
        None => return -1,
    };
    let cert = match state.tls.ssl().peer_certificate() {
        Some(c) => c,
        None => return -1,
    };
    let der = match cert.to_der() {
        Ok(d) => d,
        Err(_) => return -1,
    };
    if der.len() > out_len {
        return -1;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(der.as_ptr(), out, der.len());
    }
    der.len() as i32
}

#[no_mangle]
pub extern "C" fn net_tls_close(engine_handle: NetEngineHandle, tls_handle: TlsHandle) -> i32 {
    if engine_handle.is_null() || tls_handle.is_null() {
        return NS_ERROR_FAILURE;
    }
    let engine = unsafe { &*(engine_handle as *const NetEngine) };
    let tls_id = tls_handle as usize;
    let mut eng_state = match engine.state.lock() {
        Ok(s) => s,
        Err(_) => return NS_ERROR_FAILURE,
    };
    match eng_state.tls_states.remove(&tls_id) {
        Some(mut state) => {
            state.is_closed = true;
            let _ = state.tls.shutdown();
            NS_OK
        }
        None => NS_ERROR_FAILURE,
    }
}

/// Rustls verification result.
#[repr(C)]
pub enum TlsVerifyResult {
    Accepted = 0,
    Rejected = -1,
    NotEstablished = -2,
}

#[no_mangle]
pub extern "C" fn net_http3_drive(engine_handle: NetEngineHandle, conn_handle: ConnHandle) -> i32 {
    if engine_handle.is_null() || conn_handle.is_null() {
        return -1;
    }
    let engine = unsafe { &*(engine_handle as *const NetEngine) };
    let conn_id = conn_handle as usize;
    let mut eng_state = match engine.state.lock() {
        Ok(s) => s,
        Err(_) => return -1,
    };

    match eng_state.quic_conns.get_mut(&conn_id) {
        Some(state) => state.drive_nonblocking(),
        None => -1,
    }
}

/// Close a QUIC connection and release all associated state.
#[no_mangle]
pub extern "C" fn net_http3_close(engine_handle: NetEngineHandle, conn_handle: ConnHandle) -> i32 {
    if engine_handle.is_null() || conn_handle.is_null() {
        return NS_ERROR_FAILURE;
    }
    let engine = unsafe { &*(engine_handle as *const NetEngine) };
    let conn_id = conn_handle as usize;
    let mut eng_state = match engine.state.lock() {
        Ok(s) => s,
        Err(_) => return NS_ERROR_FAILURE,
    };

    // Drain the connection cleanly so the peer sees a CONNECTION_CLOSE.
    if let Some(mut state) = eng_state.quic_conns.remove(&conn_id) {
        state.close_gracefully();
    }
    NS_OK
}

/// Migrate a live QUIC connection to a new local IP address and port (RFC 9000 Section 9).
/// Rebinds the local socket without resetting the connection ID, TLS handshake, or active streams.
#[no_mangle]
pub extern "C" fn net_quic_migrate(
    engine_handle: NetEngineHandle,
    conn_handle: ConnHandle,
    new_local_ip: *const c_char,
    new_local_port: u16,
) -> i32 {
    if engine_handle.is_null() || conn_handle.is_null() || new_local_ip.is_null() {
        return NS_ERROR_FAILURE;
    }
    let engine = unsafe { &*(engine_handle as *const NetEngine) };
    let conn_id = conn_handle as usize;

    let ip_str = unsafe { std::ffi::CStr::from_ptr(new_local_ip) }.to_string_lossy();
    let ip: std::net::IpAddr = match ip_str.parse() {
        Ok(ip) => ip,
        Err(_) => return NS_ERROR_FAILURE,
    };
    let new_addr = std::net::SocketAddr::new(ip, new_local_port);

    let new_socket = match UdpSocket::bind(new_addr) {
        Ok(s) => s,
        Err(_) => return NS_ERROR_FAILURE,
    };

    if new_socket.set_nonblocking(true).is_err() {
        return NS_ERROR_FAILURE;
    }

    let mut eng_state = match engine.state.lock() {
        Ok(s) => s,
        Err(_) => return NS_ERROR_FAILURE,
    };
    let NetEngineState {
        ref mut proactor,
        ref mut quic_conns,
        ..
    } = *eng_state;

    let state = match quic_conns.get_mut(&conn_id) {
        Some(s) => s,
        None => return NS_ERROR_FAILURE,
    };

    if proactor.attach(new_socket.as_raw_fd()).is_err() {
        return NS_ERROR_FAILURE;
    }

    let actual_local = match new_socket.local_addr() {
        Ok(a) => a,
        Err(_) => new_addr,
    };

    state.migrate_socket(new_socket, actual_local);

    NS_OK
}

// ============================================================
// RFC 6455 WebSocket Framing & Handshake C ABI
// ============================================================

/// Build an RFC 6455 HTTP/1.1 Upgrade client handshake request into `out_buf`.
///
/// Returns bytes written (`> 0`) on success, or negative error code on failure.
#[no_mangle]
pub extern "C" fn net_ws_build_handshake(
    host_ptr: *const u8,
    host_len: usize,
    path_ptr: *const u8,
    path_len: usize,
    key_ptr: *const u8,
    key_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
) -> isize {
    if host_ptr.is_null() || key_ptr.is_null() || out_buf.is_null() {
        return -1;
    }
    if path_len > 0 && path_ptr.is_null() {
        return -1;
    }
    let host_bytes = unsafe { from_raw_parts(host_ptr, host_len) };
    let path_bytes = if path_len == 0 {
        &[]
    } else {
        unsafe { from_raw_parts(path_ptr, path_len) }
    };
    let key_bytes = unsafe { from_raw_parts(key_ptr, key_len) };
    let out = unsafe { from_raw_parts_mut(out_buf, out_cap) };

    let (Ok(host), Ok(path), Ok(key)) = (
        std::str::from_utf8(host_bytes),
        std::str::from_utf8(path_bytes),
        std::str::from_utf8(key_bytes),
    ) else {
        return -1;
    };

    match crate::protocols::websocket::rfc6455::build_handshake_request(host, path, key, out) {
        Ok(written) => written as isize,
        Err(e) => e.to_c_error(),
    }
}

/// Verify a server's `Sec-WebSocket-Accept` header against the client's `Sec-WebSocket-Key`.
///
/// Returns `1` if valid, `0` if invalid, or `< 0` on error.
#[no_mangle]
pub extern "C" fn net_ws_verify_accept(
    key_ptr: *const u8,
    key_len: usize,
    accept_ptr: *const u8,
    accept_len: usize,
) -> i32 {
    if key_ptr.is_null() || accept_ptr.is_null() {
        return -1;
    }
    let key_bytes = unsafe { from_raw_parts(key_ptr, key_len) };
    let accept_bytes = unsafe { from_raw_parts(accept_ptr, accept_len) };
    let (Ok(key), Ok(accept)) = (
        std::str::from_utf8(key_bytes),
        std::str::from_utf8(accept_bytes),
    ) else {
        return -1;
    };

    match crate::protocols::websocket::rfc6455::verify_accept_key(key, accept) {
        Ok(true) => 1,
        Ok(false) => 0,
        Err(e) => e.to_c_error() as i32,
    }
}

/// Encode a masked client-to-server RFC 6455 WebSocket frame into `out_buf`.
///
/// Returns total bytes written (`> 0`) on success, or negative error code on failure.
#[no_mangle]
pub extern "C" fn net_ws_encode_frame(
    opcode: u8,
    fin: u8,
    payload_ptr: *const u8,
    payload_len: usize,
    mask_key_ptr: *const u8,
    out_buf: *mut u8,
    out_cap: usize,
) -> isize {
    if mask_key_ptr.is_null() || out_buf.is_null() {
        return -1;
    }
    if payload_len > 0 && payload_ptr.is_null() {
        return -1;
    }
    let payload = if payload_len == 0 {
        &[]
    } else {
        unsafe { from_raw_parts(payload_ptr, payload_len) }
    };
    let mask_slice = unsafe { from_raw_parts(mask_key_ptr, 4) };
    let mask_key = [mask_slice[0], mask_slice[1], mask_slice[2], mask_slice[3]];
    let out = unsafe { from_raw_parts_mut(out_buf, out_cap) };

    match crate::protocols::websocket::rfc6455::encode_client_frame(
        opcode,
        fin != 0,
        payload,
        mask_key,
        out,
    ) {
        Ok(written) => written as isize,
        Err(e) => e.to_c_error(),
    }
}

/// Decode a single unmasked server-to-client RFC 6455 WebSocket frame.
///
/// Returns total bytes consumed from `in_ptr` (`> 0`) on success, `0` if
/// incomplete (need more data), or `< 0` on protocol/argument error.
#[no_mangle]
pub extern "C" fn net_ws_decode_frame(
    in_ptr: *const u8,
    in_len: usize,
    out_opcode: *mut u8,
    out_fin: *mut u8,
    out_payload_ptr: *mut u8,
    out_payload_cap: usize,
    out_payload_len: *mut usize,
) -> isize {
    if in_ptr.is_null()
        || out_opcode.is_null()
        || out_fin.is_null()
        || out_payload_len.is_null()
    {
        return -1;
    }
    if out_payload_cap > 0 && out_payload_ptr.is_null() {
        return -1;
    }
    let input = unsafe { from_raw_parts(in_ptr, in_len) };
    let out_payload = if out_payload_cap == 0 {
        &mut []
    } else {
        unsafe { from_raw_parts_mut(out_payload_ptr, out_payload_cap) }
    };

    match crate::protocols::websocket::rfc6455::decode_server_frame(input, out_payload) {
        Ok(None) => 0,
        Ok(Some(meta)) => {
            unsafe {
                *out_opcode = meta.opcode;
                *out_fin = if meta.fin { 1 } else { 0 };
                *out_payload_len = meta.payload_len;
            }
            meta.bytes_consumed as isize
        }
        Err(e) => e.to_c_error(),
    }
}

// ============================================================
// RFC 6455 WebSocket TCP/TLS Transport C ABI (HTTP/1.1 ALPN)
// ============================================================

enum WsTransport {
    Plain(TcpStream),
    Tls(crate::protocols::tls::BoringTcpStream),
}

impl WsTransport {
    fn send_all(&mut self, data: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(stream) => {
                stream.write_all(data)?;
                stream.flush()?;
                Ok(data.len())
            }
            Self::Tls(tls) => {
                tls.write_all(data)?;
                tls.flush()?;
                Ok(data.len())
            }
        }
    }

    fn recv(&mut self, out: &mut [u8], timeout_ms: u32) -> Result<usize, isize> {
        let res = if timeout_ms == 0 {
            match self {
                Self::Plain(stream) => {
                    let _ = stream.set_nonblocking(true);
                    let r = stream.read(out);
                    let _ = stream.set_nonblocking(false);
                    r
                }
                Self::Tls(tls) => {
                    let _ = tls.get_ref().set_nonblocking(true);
                    let r = tls.read(out);
                    let _ = tls.get_ref().set_nonblocking(false);
                    r
                }
            }
        } else {
            let dur = Some(std::time::Duration::from_millis(timeout_ms as u64));
            match self {
                Self::Plain(stream) => {
                    let _ = stream.set_read_timeout(dur);
                    stream.read(out)
                }
                Self::Tls(tls) => {
                    let _ = tls.get_ref().set_read_timeout(dur);
                    tls.read(out)
                }
            }
        };

        match res {
            Ok(n) => Ok(n),
            Err(ref e)
                if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut =>
            {
                Err(-5)
            }
            Err(_) => Err(-2),
        }
    }

    fn shutdown(&mut self) {
        match self {
            Self::Plain(stream) => {
                let _ = stream.shutdown(std::net::Shutdown::Both);
            }
            Self::Tls(tls) => {
                let _ = tls.shutdown();
                let _ = tls.get_ref().shutdown(std::net::Shutdown::Both);
            }
        }
    }
}

struct WsRegistry {
    next_handle: i64,
    conns: HashMap<i64, Arc<std::sync::Mutex<WsTransport>>>,
}

fn ws_registry() -> &'static std::sync::Mutex<WsRegistry> {
    static REGISTRY: std::sync::OnceLock<std::sync::Mutex<WsRegistry>> = std::sync::OnceLock::new();
    REGISTRY.get_or_init(|| {
        std::sync::Mutex::new(WsRegistry {
            next_handle: 1,
            conns: HashMap::new(),
        })
    })
}

fn ws_tls_config() -> Result<Arc<BoringTlsConfig>, String> {
    static TLS_CFG: std::sync::OnceLock<Result<Arc<BoringTlsConfig>, String>> =
        std::sync::OnceLock::new();
    TLS_CFG
        .get_or_init(|| {
            let store = Arc::new(BoringSessionStore::new_default());
            BoringTlsConfig::new_with_alpn(
                TlsFingerprintProfile::Chrome,
                store,
                b"\x08http/1.1",
            )
            .map(Arc::new)
        })
        .clone()
}

/// Open a fail-closed WebSocket TCP or TLS (HTTP/1.1 ALPN only) connection.
///
/// Returns an opaque handle `> 0` on success, or negative error code:
/// - `-1`: invalid argument (null/empty host, invalid UTF-8, port 0)
/// - `-2`: DNS resolution or TCP connect failed
/// - `-3`: TLS handshake, peer verification, or ALPN check failed (fail-closed)
/// - `-4`: connect timeout
#[no_mangle]
pub extern "C" fn net_ws_connect(
    host_ptr: *const u8,
    host_len: usize,
    port: u16,
    use_tls: i32,
    timeout_ms: u32,
) -> i64 {
    if host_ptr.is_null() || host_len == 0 || port == 0 {
        return -1;
    }
    let host_bytes = unsafe { from_raw_parts(host_ptr, host_len) };
    let host = match std::str::from_utf8(host_bytes) {
        Ok(h) if !h.is_empty() => h,
        _ => return -1,
    };

    let addrs = match format!("{}:{}", host, port).to_socket_addrs() {
        Ok(a) => a,
        Err(_) => return -2,
    };

    let mut stream = None;
    let mut saw_timeout = false;
    for addr in addrs {
        let res = if timeout_ms > 0 {
            TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(timeout_ms as u64))
        } else {
            TcpStream::connect(addr)
        };
        match res {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(ref e) if e.kind() == ErrorKind::TimedOut => {
                saw_timeout = true;
            }
            Err(_) => {}
        }
    }

    let stream = match stream {
        Some(s) => s,
        None => return if saw_timeout { -4 } else { -2 },
    };

    let _ = stream.set_nodelay(true);
    if timeout_ms > 0 {
        let dur = Some(std::time::Duration::from_millis(timeout_ms as u64));
        let _ = stream.set_read_timeout(dur);
        let _ = stream.set_write_timeout(dur);
    }

    let transport = if use_tls != 0 {
        let cfg = match ws_tls_config() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("[z-net] net_ws_connect TLS config init failed: {}", e);
                return -3;
            }
        };
        let tls = match cfg.connect_blocking(host, stream, None) {
            Ok(t) => t,
            Err(e) => {
                eprintln!(
                    "[z-net] net_ws_connect TLS handshake/verify failed for {}:{}: {}",
                    host, port, e
                );
                return -3;
            }
        };
        // Fail closed if server somehow negotiated anything other than http/1.1.
        if let Some(alpn) = tls.ssl().selected_alpn_protocol() {
            if alpn != b"http/1.1" {
                eprintln!(
                    "[z-net] net_ws_connect rejected non-http/1.1 ALPN for {}:{}",
                    host, port
                );
                return -3;
            }
        }
        WsTransport::Tls(tls)
    } else {
        WsTransport::Plain(stream)
    };

    let mut reg = match ws_registry().lock() {
        Ok(r) => r,
        Err(_) => return -2,
    };
    let handle = reg.next_handle;
    reg.next_handle = reg.next_handle.checked_add(1).unwrap_or(1);
    reg.conns
        .insert(handle, Arc::new(std::sync::Mutex::new(transport)));
    handle
}

/// Send raw bytes over a WebSocket transport handle.
///
/// Returns bytes sent (`>= 0`) on success, `-1` on invalid handle/arg, or `-2` on I/O error.
#[no_mangle]
pub extern "C" fn net_ws_send_raw(handle: i64, data_ptr: *const u8, data_len: usize) -> isize {
    if handle <= 0 || (data_len > 0 && data_ptr.is_null()) {
        return -1;
    }
    if data_len == 0 {
        // Still validate handle exists.
        let exists = ws_registry()
            .lock()
            .map(|r| r.conns.contains_key(&handle))
            .unwrap_or(false);
        return if exists { 0 } else { -1 };
    }
    let conn = {
        let reg = match ws_registry().lock() {
            Ok(r) => r,
            Err(_) => return -1,
        };
        match reg.conns.get(&handle) {
            Some(c) => c.clone(),
            None => return -1,
        }
    };
    let data = unsafe { from_raw_parts(data_ptr, data_len) };
    let mut guard = match conn.lock() {
        Ok(g) => g,
        Err(_) => return -2,
    };
    match guard.send_all(data) {
        Ok(n) => n as isize,
        Err(_) => -2,
    }
}

/// Receive raw bytes from a WebSocket transport handle.
///
/// Returns:
/// - `> 0`: bytes read
/// - `0`: clean EOF
/// - `-5`: timeout / would-block
/// - `-1`: invalid handle or invalid argument
/// - `-2`: I/O error
#[no_mangle]
pub extern "C" fn net_ws_recv_raw(
    handle: i64,
    out_ptr: *mut u8,
    out_cap: usize,
    timeout_ms: u32,
) -> isize {
    if handle <= 0 || out_ptr.is_null() || out_cap == 0 {
        return -1;
    }
    let conn = {
        let reg = match ws_registry().lock() {
            Ok(r) => r,
            Err(_) => return -1,
        };
        match reg.conns.get(&handle) {
            Some(c) => c.clone(),
            None => return -1,
        }
    };
    let out = unsafe { from_raw_parts_mut(out_ptr, out_cap) };
    let mut guard = match conn.lock() {
        Ok(g) => g,
        Err(_) => return -2,
    };
    match guard.recv(out, timeout_ms) {
        Ok(n) => n as isize,
        Err(code) => code,
    }
}

/// Close and release a WebSocket transport handle.
///
/// Returns `0` on success, or `-1` if the handle is invalid.
#[no_mangle]
pub extern "C" fn net_ws_close_conn(handle: i64) -> i32 {
    if handle <= 0 {
        return -1;
    }
    let removed = match ws_registry().lock() {
        Ok(mut reg) => reg.conns.remove(&handle),
        Err(_) => return -1,
    };
    match removed {
        Some(conn) => {
            if let Ok(mut guard) = conn.lock() {
                guard.shutdown();
            }
            0
        }
        None => -1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ws_transport_validation_and_loopback_roundtrip() {
        use std::net::TcpListener;

        // Invalid host / port rejections
        assert_eq!(net_ws_connect(std::ptr::null(), 0, 80, 0, 100), -1);
        assert_eq!(net_ws_connect(b"".as_ptr(), 0, 80, 0, 100), -1);
        assert_eq!(net_ws_connect(b"127.0.0.1".as_ptr(), 9, 0, 0, 100), -1);

        // Invalid handle rejections
        let mut buf = [0u8; 64];
        assert_eq!(net_ws_send_raw(0, b"hi".as_ptr(), 2), -1);
        assert_eq!(net_ws_send_raw(999_999, b"hi".as_ptr(), 2), -1);
        assert_eq!(net_ws_recv_raw(0, buf.as_mut_ptr(), buf.len(), 10), -1);
        assert_eq!(net_ws_recv_raw(999_999, buf.as_mut_ptr(), buf.len(), 10), -1);
        assert_eq!(net_ws_close_conn(0), -1);
        assert_eq!(net_ws_close_conn(999_999), -1);

        // Loopback plaintext TCP roundtrip
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ws loopback");
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().expect("accept");
            let mut req = [0u8; 64];
            let n = conn.read(&mut req).expect("server read");
            assert_eq!(&req[..n], b"ping-ws");
            conn.write_all(b"pong-ws").expect("server write");
            conn.flush().expect("server flush");
        });

        let host = b"127.0.0.1";
        let handle = net_ws_connect(host.as_ptr(), host.len(), port, 0, 1000);
        assert!(handle > 0, "expected valid handle, got {}", handle);

        let sent = net_ws_send_raw(handle, b"ping-ws".as_ptr(), 7);
        assert_eq!(sent, 7);

        let recvd = net_ws_recv_raw(handle, buf.as_mut_ptr(), buf.len(), 1000);
        assert_eq!(recvd, 7);
        assert_eq!(&buf[..7], b"pong-ws");

        assert_eq!(net_ws_close_conn(handle), 0);
        // Double close fails with -1
        assert_eq!(net_ws_close_conn(handle), -1);

        server.join().expect("server join");
    }

    #[test]
    fn engine_configures_boring_tls_profile() {
        let engine = NetEngine::new().expect("engine must initialize");
        assert_eq!(engine.tls_config.profile, TlsFingerprintProfile::Chrome);
    }

    #[test]
    fn test_c_abi_net_http_execute_roundtrip() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
        let port = listener.local_addr().unwrap().port();

        let server_thread = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                let response = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 18\r\n\r\n{\"status\":\"ready\"}";
                let _ = stream.write_all(response);
            }
        });

        let engine = net_engine_create();
        assert!(!engine.is_null());

        let method = std::ffi::CString::new("GET").unwrap();
        let url = std::ffi::CString::new(format!("http://127.0.0.1:{}/status", port)).unwrap();

        let mut raw_resp: *mut ZNetHttpRawResponse = std::ptr::null_mut();
        let res = net_http_execute(
            engine,
            0,
            method.as_ptr(),
            url.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            std::ptr::null(),
            0,
            true,
            &mut raw_resp,
        );

        server_thread.join().unwrap();
        assert_eq!(res, NS_OK);
        assert!(!raw_resp.is_null());

        unsafe {
            assert_eq!((*raw_resp).status, 200);
            assert_eq!((*raw_resp).body_len, 18);
            let body = std::slice::from_raw_parts((*raw_resp).body_data, (*raw_resp).body_len);
            assert_eq!(body, b"{\"status\":\"ready\"}");
        }

        net_http_response_free(raw_resp);
        net_engine_destroy(engine);
    }

    #[test]
    fn test_c_abi_net_http_execute_streaming_and_cookie_jar() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
        let port = listener.local_addr().unwrap().port();

        let server_thread = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                let response = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10\r\n\r\n0123456789";
                let _ = stream.write_all(response);
            }
        });

        let engine = net_engine_create();
        assert!(!engine.is_null());

        struct Context {
            status: u16,
            body: Vec<u8>,
            done: bool,
        }

        let mut ctx = Context {
            status: 0,
            body: Vec::new(),
            done: false,
        };

        extern "C" fn on_headers(
            status: u16,
            _reason: *const c_char,
            _count: usize,
            _names: *const *const c_char,
            _vals: *const *const c_char,
            user_data: *mut c_void,
        ) {
            let ctx = unsafe { &mut *(user_data as *mut Context) };
            ctx.status = status;
        }

        extern "C" fn on_data(chunk: *const u8, len: usize, user_data: *mut c_void) {
            let ctx = unsafe { &mut *(user_data as *mut Context) };
            let slice = unsafe { std::slice::from_raw_parts(chunk, len) };
            ctx.body.extend_from_slice(slice);
        }

        extern "C" fn on_complete(_keep_alive: bool, user_data: *mut c_void) {
            let ctx = unsafe { &mut *(user_data as *mut Context) };
            ctx.done = true;
        }

        let callbacks = ZNetHttpStreamCallbacks {
            user_data: &mut ctx as *mut _ as *mut c_void,
            on_headers: Some(on_headers),
            on_data: Some(on_data),
            on_complete: Some(on_complete),
            is_cancelled: None,
        };

        let method = std::ffi::CString::new("GET").unwrap();
        let url = std::ffi::CString::new(format!("http://127.0.0.1:{}/stream", port)).unwrap();

        let res = net_http_execute_streaming(
            engine,
            0,
            method.as_ptr(),
            url.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            std::ptr::null(),
            0,
            0,
            &callbacks,
        );

        server_thread.join().unwrap();
        assert_eq!(res, NS_OK);
        assert_eq!(ctx.status, 200);
        assert_eq!(ctx.body, b"0123456789");
        assert!(ctx.done);

        // Test cookie jar C ABI
        let cookie_val = std::ffi::CString::new("pref=dark; Path=/").unwrap();
        let store_res = net_cookie_jar_store(engine, 1, url.as_ptr(), cookie_val.as_ptr());
        assert_eq!(store_res, NS_OK);

        let mut out_header = [0 as c_char; 256];
        let get_res = net_cookie_jar_get_header(engine, 1, url.as_ptr(), out_header.as_mut_ptr(), out_header.len());
        assert_eq!(get_res, NS_OK);
        let header_str = unsafe { std::ffi::CStr::from_ptr(out_header.as_ptr()).to_string_lossy() };
        assert!(header_str.contains("pref=dark"));

        net_cookie_jar_clear(engine, 1);
        let _ = net_cookie_jar_get_header(engine, 1, url.as_ptr(), out_header.as_mut_ptr(), out_header.len());
        assert_eq!(out_header[0], 0);

        net_engine_destroy(engine);
    }

    #[test]
    fn test_c_abi_quic_connection_migration() {
        let engine = net_engine_create();
        assert!(!engine.is_null());

        let mock_server = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind mock udp server");
        let server_port = mock_server.local_addr().unwrap().port();

        let host = std::ffi::CString::new("127.0.0.1").unwrap();
        let conn_handle = net_http3_connect(engine, host.as_ptr(), server_port);
        assert!(!conn_handle.is_null());

        // Migrate connection to a new local address
        let new_ip = std::ffi::CString::new("127.0.0.1").unwrap();
        let migrate_res = net_quic_migrate(engine, conn_handle, new_ip.as_ptr(), 0);
        assert_eq!(migrate_res, NS_OK);

        // Drive the connection state machine post-migration
        let drive_res = net_http3_drive(engine, conn_handle);
        assert!(drive_res >= 0);

        // Close connection cleanly
        let close_res = net_http3_close(engine, conn_handle);
        assert_eq!(close_res, NS_OK);

        net_engine_destroy(engine);
    }

    #[test]
    fn test_c_abi_net_get_metrics_returns_stable_engine_pointer() {
        assert!(net_get_metrics(std::ptr::null_mut()).is_null());

        let engine = net_engine_create();
        assert!(!engine.is_null());

        let ptr1 = net_get_metrics(engine);
        let ptr2 = net_get_metrics(engine);
        assert!(!ptr1.is_null());
        assert_eq!(ptr1, ptr2, "net_get_metrics must return stable engine-owned pointer without leaking");
        unsafe {
            assert_eq!((*ptr1).connection_quality_score, 100.0);
        }

        net_engine_destroy(engine);
    }

    #[test]
    fn test_net_connect_tls_fails_closed_on_plaintext_peer() {
        use std::io::Write;
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind plaintext listener");
        let port = listener.local_addr().unwrap().port();

        let server = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                let _ = stream.flush();
            }
        });

        let engine = net_engine_create();
        assert!(!engine.is_null());

        let host = std::ffi::CString::new("127.0.0.1").unwrap();
        let conn = net_connect_tls(engine, host.as_ptr(), port, true);
        server.join().unwrap();

        assert!(
            conn.is_null(),
            "net_connect_tls(use_tls=true) must fail closed instead of inserting a plaintext connection"
        );
        let eng_ref = unsafe { &*(engine as *const NetEngine) };
        assert!(
            eng_ref.state.lock().unwrap().connections.is_empty(),
            "failed TLS connection must not be inserted into connections map"
        );

        net_engine_destroy(engine);
    }

    #[test]
    fn test_net_get_metrics_does_not_reset_existing_fields() {
        let mut engine = NetEngine::new().expect("engine init");
        engine.metrics.total_packets_sent = 42;
        engine.metrics.total_packets_received = 99;
        engine.metrics.packet_loss_rate = 0.025;
        engine.metrics.average_latency_ms = 14.5;
        engine.metrics.jitter_ms = 1.75;
        engine.metrics.throughput_mbps = 123.4;
        engine.metrics.connection_quality_score = 88.0;

        let handle = Box::into_raw(Box::new(engine)) as NetEngineHandle;
        let ptr = net_get_metrics(handle);
        assert!(!ptr.is_null());
        unsafe {
            assert_eq!((*ptr).total_packets_sent, 42);
            assert_eq!((*ptr).total_packets_received, 99);
            assert_eq!((*ptr).packet_loss_rate, 0.025);
            assert_eq!((*ptr).average_latency_ms, 14.5);
            assert_eq!((*ptr).jitter_ms, 1.75);
            assert_eq!((*ptr).throughput_mbps, 123.4);
            assert_eq!((*ptr).connection_quality_score, 88.0);
        }
        net_engine_destroy(handle);
    }

    #[test]
    fn test_write_all_to_ring_drains_when_payload_exceeds_capacity() {
        let mut backing = vec![0u8; 16];
        let ring = Box::new(BodyRingDescriptor {
            buffer_ptr: backing.as_mut_ptr(),
            capacity: backing.len(),
            _pad1: [0; 64],
            head: AtomicU64::new(0),
            _pad2: [0; 64],
            tail: AtomicU64::new(0),
            _pad3: [0; 48],
            pause_fd: AtomicI32::new(-1),
            futex_word: AtomicU32::new(0),
            is_closed: AtomicBool::new(false),
        });
        let ring_ptr = &*ring as *const BodyRingDescriptor as usize;
        let payload = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
        let expected_len = payload.len();

        let reader = std::thread::spawn(move || {
            let ring = unsafe { &*(ring_ptr as *const BodyRingDescriptor) };
            let mut collected = Vec::with_capacity(expected_len);
            while collected.len() < expected_len {
                let avail = ring.available_read();
                if avail > 0 {
                    let tail = ring.tail.load(Ordering::Acquire);
                    let tail_idx = (tail % ring.capacity as u64) as usize;
                    let first = avail.min(ring.capacity - tail_idx);
                    unsafe {
                        collected.extend_from_slice(std::slice::from_raw_parts(
                            ring.buffer_ptr.add(tail_idx),
                            first,
                        ));
                        if avail > first {
                            collected.extend_from_slice(std::slice::from_raw_parts(
                                ring.buffer_ptr,
                                avail - first,
                            ));
                        }
                    }
                    ring.tail.fetch_add(avail as u64, Ordering::Release);
                    ring.signal_resume();
                } else {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
            }
            collected
        });

        write_all_to_ring(&ring, payload);
        let received = reader.join().unwrap();
        assert_eq!(received.as_slice(), payload);
    }

    #[test]
    fn net_poll_empty_engine_returns_zero() {
        let engine = net_engine_create();
        assert!(!engine.is_null());
        assert_eq!(net_poll(engine, 10), 0);
        net_engine_destroy(engine);
    }
}

#[cfg(test)]
mod session_proxy_ffi_tests {
    use super::*;
    use std::ffi::CString;

    #[test]
    fn net_session_set_proxy_null_and_invalid_mode() {
        assert_eq!(
            net_session_set_proxy(std::ptr::null_mut(), 1, 0, std::ptr::null(), std::ptr::null(), std::ptr::null(), std::ptr::null()),
            NS_ERROR_FAILURE
        );
        assert_eq!(net_session_clear_proxy(std::ptr::null_mut(), 1), NS_ERROR_FAILURE);

        let handle = net_engine_create();
        assert!(!handle.is_null());
        assert_eq!(
            net_session_set_proxy(handle, 1, 99, std::ptr::null(), std::ptr::null(), std::ptr::null(), std::ptr::null()),
            NS_ERROR_FAILURE
        );
        net_engine_destroy(handle);
    }

    #[test]
    fn net_session_set_proxy_roundtrip_and_bypass() {
        let handle = net_engine_create();
        assert!(!handle.is_null());
        let http_p = CString::new("http://10.0.0.2:8080").unwrap();
        let https_p = CString::new("socks5://10.0.0.3:1080").unwrap();
        let no_p = CString::new("local.test, .corp.example").unwrap();

        assert_eq!(
            net_session_set_proxy(handle, 5, 2, http_p.as_ptr(), https_p.as_ptr(), no_p.as_ptr(), std::ptr::null()),
            NS_OK
        );
        let engine = unsafe { &*(handle as *const NetEngine) };
        let r_http = engine.http_engine.resolve_proxy_for_session(5, "http://example.org/", "example.org", false);
        assert_eq!((r_http.scheme, r_http.host.as_str(), r_http.port), (protocols::proxy::ProxyScheme::Http, "10.0.0.2", 8080));
        let r_https = engine.http_engine.resolve_proxy_for_session(5, "https://example.org/", "example.org", true);
        assert_eq!((r_https.scheme, r_https.host.as_str(), r_https.port), (protocols::proxy::ProxyScheme::Socks5, "10.0.0.3", 1080));
        let r_bypass = engine.http_engine.resolve_proxy_for_session(5, "https://a.corp.example/", "a.corp.example", true);
        assert_eq!(r_bypass.scheme, protocols::proxy::ProxyScheme::Direct);

        // Mode 1 = NoProxy
        assert_eq!(
            net_session_set_proxy(handle, 5, 1, std::ptr::null(), std::ptr::null(), std::ptr::null(), std::ptr::null()),
            NS_OK
        );
        let r_direct = engine.http_engine.resolve_proxy_for_session(5, "https://example.org/", "example.org", true);
        assert_eq!(r_direct.scheme, protocols::proxy::ProxyScheme::Direct);

        assert_eq!(net_session_clear_proxy(handle, 5), NS_OK);
        net_engine_destroy(handle);
    }
}
