//! WebSocket protocol support (RFC 6455 and RFC 9220).

pub mod frame;
pub mod h3_ws;
pub mod rfc6455;

pub use frame::{Opcode, WebSocketFrame};
pub use h3_ws::{H3WebSocketHandshake, H3WebSocketSession};
pub use rfc6455::{DecodedFrameMeta, Rfc6455Error};
