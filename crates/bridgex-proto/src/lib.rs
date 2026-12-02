//! Wire protocol shared by the bridgex server and client.
//!
//! Frames are `u32` big-endian length + JSON payload; see [`frame`].

#![forbid(unsafe_code)]

pub mod error;
pub mod frame;
pub mod message;
pub mod subdomain;

pub use error::ProtoError;
pub use frame::{read_frame, write_frame, FrameReader, MAX_FRAME};
pub use message::{ClientMsg, ErrorCode, Pair, Protocol, ServerMsg, PROTOCOL_VERSION};
pub use subdomain::{random_subdomain, validate_cname, validate_subdomain, SubdomainError};
