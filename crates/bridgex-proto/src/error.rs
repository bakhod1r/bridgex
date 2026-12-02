//! Protocol-level errors.

use std::io;

/// Errors from framing and (de)serialisation.
#[derive(Debug, thiserror::Error)]
pub enum ProtoError {
    /// Underlying transport failure (includes truncated frames as `UnexpectedEof`).
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    /// Frame length exceeds [`crate::MAX_FRAME`].
    #[error("frame of {len} bytes exceeds maximum of {max}")]
    FrameTooLarge { len: usize, max: usize },
    /// Payload was not valid JSON for the expected type.
    #[error("failed to decode frame: {0}")]
    Decode(#[source] serde_json::Error),
    /// Message could not be serialised.
    #[error("failed to encode frame: {0}")]
    Encode(#[source] serde_json::Error),
}
