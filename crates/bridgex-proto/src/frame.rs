//! Length-prefixed JSON framing.
//!
//! ```text
//! +----------------+---------------------------+
//! | u32 BE length  | JSON payload (UTF-8)      |
//! +----------------+---------------------------+
//! ```

use std::io;

use bytes::{Buf, BytesMut};
use serde::{de::DeserializeOwned, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::ProtoError;

/// Maximum payload size of a single frame (64 KiB).
pub const MAX_FRAME: usize = 64 * 1024;

const LEN_PREFIX: usize = 4;

fn check_len(len: usize) -> Result<(), ProtoError> {
    if len > MAX_FRAME {
        Err(ProtoError::FrameTooLarge {
            len,
            max: MAX_FRAME,
        })
    } else {
        Ok(())
    }
}

fn decode<T: DeserializeOwned>(payload: &[u8]) -> Result<T, ProtoError> {
    serde_json::from_slice(payload).map_err(ProtoError::Decode)
}

/// Read one frame.
///
/// The length is validated before any payload buffer is allocated.
///
/// # Cancel safety
/// **Not cancel-safe**: dropping the future mid-frame loses consumed bytes and desyncs the
/// stream. Use it only where cancellation ends the connection, or use [`FrameReader`] inside
/// `select!`.
pub async fn read_frame<R, T>(r: &mut R) -> Result<T, ProtoError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut prefix = [0u8; LEN_PREFIX];
    r.read_exact(&mut prefix).await?;
    let len = u32::from_be_bytes(prefix) as usize;
    check_len(len)?;
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload).await?;
    decode(&payload)
}

/// Write one frame (prefix and payload in a single `write_all`) and flush.
///
/// # Cancel safety
/// **Not cancel-safe**: a partially written frame corrupts the stream. Drive it from a
/// dedicated writer task that is never cancelled mid-write.
pub async fn write_frame<W, T>(w: &mut W, msg: &T) -> Result<(), ProtoError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let mut buf = vec![0u8; LEN_PREFIX];
    serde_json::to_writer(&mut buf, msg).map_err(ProtoError::Encode)?;
    let len = buf.len() - LEN_PREFIX;
    check_len(len)?;
    // `len <= MAX_FRAME`, so it always fits in u32.
    buf[..LEN_PREFIX].copy_from_slice(&(len as u32).to_be_bytes());
    w.write_all(&buf).await?;
    w.flush().await?;
    Ok(())
}

/// Buffered, cancel-safe frame reader.
///
/// Partial frames stay in the internal buffer, so [`FrameReader::read`] can be used as a
/// `select!` branch. Bytes read past the end of a frame are retained; recover them with
/// [`FrameReader::into_parts`] before switching a stream to raw copying.
#[derive(Debug)]
pub struct FrameReader<R> {
    inner: R,
    buf: BytesMut,
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            buf: BytesMut::new(),
        }
    }

    /// Read the next frame.
    ///
    /// # Cancel safety
    /// Cancel-safe: `read_buf` is the only await point and consumed bytes are kept.
    pub async fn read<T: DeserializeOwned>(&mut self) -> Result<T, ProtoError> {
        loop {
            if let Some(prefix) = self.buf.first_chunk::<LEN_PREFIX>() {
                let len = u32::from_be_bytes(*prefix) as usize;
                check_len(len)?;
                if self.buf.len() >= LEN_PREFIX + len {
                    self.buf.advance(LEN_PREFIX);
                    let payload = self.buf.split_to(len);
                    return decode(&payload);
                }
            }
            if self.inner.read_buf(&mut self.buf).await? == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
            }
        }
    }

    /// Return the inner reader plus any bytes buffered beyond the last frame.
    pub fn into_parts(self) -> (R, BytesMut) {
        (self.inner, self.buf)
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::time::Duration;

    use tokio::io::{duplex, AsyncWriteExt};
    use tokio::time::timeout;

    use super::*;
    use crate::message::*;

    fn client_msgs() -> Vec<ClientMsg> {
        vec![
            ClientMsg::Hello {
                version: PROTOCOL_VERSION,
                client: "c/1".into(),
            },
            ClientMsg::OpenTunnel {
                protocol: Protocol::Http,
                subdomain: Some("foo".into()),
                cname: Some("a.example.com".into()),
                token: "tok".into(),
            },
            ClientMsg::OpenTunnel {
                protocol: Protocol::Tcp,
                subdomain: None,
                cname: None,
                token: String::new(),
            },
            ClientMsg::Ping { nonce: u64::MAX },
            ClientMsg::Pong { nonce: 0 },
            ClientMsg::Close,
        ]
    }

    fn server_msgs() -> Vec<ServerMsg> {
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let mut v = vec![
            ServerMsg::Welcome {
                version: 1,
                server: "s".into(),
                heartbeat_secs: 15,
            },
            ServerMsg::TunnelOpened {
                tunnel_id: "t".into(),
                hostname: "h".into(),
                protocol: Protocol::Http,
                public_port: None,
                private_port: 1,
                tls: true,
            },
            ServerMsg::TunnelOpened {
                tunnel_id: "t".into(),
                hostname: "h".into(),
                protocol: Protocol::Tcp,
                public_port: Some(65535),
                private_port: 20000,
                tls: false,
            },
            ServerMsg::ConnectionReceived {
                conn_id: u64::MAX,
                client_ip: ip,
                client_port: 9,
            },
            ServerMsg::ConnectionReceived {
                conn_id: 0,
                client_ip: "2001:db8::1".parse().unwrap(),
                client_port: 0,
            },
            ServerMsg::Ping { nonce: 1 },
            ServerMsg::Pong { nonce: 2 },
            ServerMsg::Shutdown {
                reason: "bye \u{1F44B}".into(),
                retry_after_secs: 5,
            },
        ];
        for code in [
            ErrorCode::VersionMismatch,
            ErrorCode::Unauthorized,
            ErrorCode::SubdomainInvalid,
            ErrorCode::SubdomainTaken,
            ErrorCode::TunnelLimit,
            ErrorCode::ConnLimit,
            ErrorCode::RateLimited,
            ErrorCode::Internal,
        ] {
            v.push(ServerMsg::Error {
                code,
                message: "msg".into(),
            });
        }
        v
    }

    async fn round_trip<T>(msg: T)
    where
        T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug,
    {
        let (mut a, mut b) = duplex(MAX_FRAME * 2);
        write_frame(&mut a, &msg).await.unwrap();
        let got: T = timeout(Duration::from_secs(5), read_frame(&mut b))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, msg);
    }

    #[tokio::test]
    async fn round_trip_every_variant() {
        for m in client_msgs() {
            round_trip(m).await;
        }
        for m in server_msgs() {
            round_trip(m).await;
        }
        round_trip(Pair {
            conn_id: 42,
            tunnel_id: "abc".into(),
        })
        .await;
    }

    #[tokio::test]
    async fn frame_reader_round_trip_back_to_back() {
        let (mut a, b) = duplex(MAX_FRAME);
        for m in client_msgs() {
            write_frame(&mut a, &m).await.unwrap();
        }
        let mut r = FrameReader::new(b);
        for m in client_msgs() {
            let got: ClientMsg = timeout(Duration::from_secs(5), r.read())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(got, m);
        }
    }

    #[tokio::test]
    async fn oversize_prefix_rejected_without_payload() {
        let (mut a, mut b) = duplex(64);
        a.write_all(&((MAX_FRAME as u32 + 1).to_be_bytes()))
            .await
            .unwrap();
        // No payload is ever sent: rejection must come from the prefix alone.
        let err = read_frame::<_, ClientMsg>(&mut b).await.unwrap_err();
        assert!(
            matches!(err, ProtoError::FrameTooLarge { len, max } if len == MAX_FRAME + 1 && max == MAX_FRAME)
        );

        let (mut a, b) = duplex(64);
        a.write_all(&u32::MAX.to_be_bytes()).await.unwrap();
        let err = FrameReader::new(b).read::<ClientMsg>().await.unwrap_err();
        assert!(matches!(err, ProtoError::FrameTooLarge { .. }));
    }

    #[tokio::test]
    async fn max_size_frame_accepted_and_oversize_write_rejected() {
        // Build a JSON payload of exactly MAX_FRAME bytes.
        let overhead = serde_json::to_string(&Pair {
            conn_id: 0,
            tunnel_id: String::new(),
        })
        .unwrap()
        .len();
        let exact = Pair {
            conn_id: 0,
            tunnel_id: "x".repeat(MAX_FRAME - overhead),
        };
        round_trip(exact).await;

        let (mut a, _b) = duplex(MAX_FRAME * 2);
        let big = Pair {
            conn_id: 0,
            tunnel_id: "x".repeat(MAX_FRAME - overhead + 1),
        };
        let err = write_frame(&mut a, &big).await.unwrap_err();
        assert!(matches!(err, ProtoError::FrameTooLarge { .. }));
    }

    #[tokio::test]
    async fn truncated_frames_are_unexpected_eof() {
        // Truncated prefix.
        let (mut a, mut b) = duplex(64);
        a.write_all(&[0, 0]).await.unwrap();
        drop(a);
        let err = read_frame::<_, ClientMsg>(&mut b).await.unwrap_err();
        assert!(matches!(err, ProtoError::Io(e) if e.kind() == io::ErrorKind::UnexpectedEof));

        // Truncated payload.
        let (mut a, mut b) = duplex(64);
        a.write_all(&10u32.to_be_bytes()).await.unwrap();
        a.write_all(b"{\"ty").await.unwrap();
        drop(a);
        let err = read_frame::<_, ClientMsg>(&mut b).await.unwrap_err();
        assert!(matches!(err, ProtoError::Io(e) if e.kind() == io::ErrorKind::UnexpectedEof));

        // Same through FrameReader; clean EOF on empty stream too.
        let (mut a, b) = duplex(64);
        a.write_all(&10u32.to_be_bytes()).await.unwrap();
        drop(a);
        let err = FrameReader::new(b).read::<ClientMsg>().await.unwrap_err();
        assert!(matches!(err, ProtoError::Io(e) if e.kind() == io::ErrorKind::UnexpectedEof));
    }

    #[tokio::test]
    async fn garbage_and_empty_payloads_are_decode_errors() {
        for payload in [&b"not json"[..], b"", b"{\"type\":\"nope\"}"] {
            let (mut a, mut b) = duplex(64);
            a.write_all(&(payload.len() as u32).to_be_bytes())
                .await
                .unwrap();
            a.write_all(payload).await.unwrap();
            let err = read_frame::<_, ClientMsg>(&mut b).await.unwrap_err();
            assert!(matches!(err, ProtoError::Decode(_)), "{err:?}");
        }
    }

    #[tokio::test]
    async fn frame_reader_is_cancel_safe_across_partial_delivery() {
        let (mut a, b) = duplex(MAX_FRAME);
        let mut r = FrameReader::new(b);

        let msg = ClientMsg::Ping { nonce: 99 };
        let mut wire = Vec::new();
        write_frame(&mut wire, &msg).await.unwrap();

        // Deliver one byte at a time; cancel the read after every byte.
        for byte in &wire[..wire.len() - 1] {
            a.write_all(std::slice::from_ref(byte)).await.unwrap();
            let res = timeout(Duration::from_millis(10), r.read::<ClientMsg>()).await;
            assert!(res.is_err(), "frame must not complete early");
        }
        a.write_all(&wire[wire.len() - 1..]).await.unwrap();
        let got: ClientMsg = timeout(Duration::from_secs(5), r.read())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, msg);
    }

    #[tokio::test]
    async fn into_parts_preserves_trailing_bytes() {
        let (mut a, b) = duplex(MAX_FRAME);
        let mut wire = Vec::new();
        write_frame(
            &mut wire,
            &Pair {
                conn_id: 1,
                tunnel_id: "t".into(),
            },
        )
        .await
        .unwrap();
        wire.extend_from_slice(b"GET / HTTP/1.1\r\n");
        a.write_all(&wire).await.unwrap();

        let mut r = FrameReader::new(b);
        let pair: Pair = r.read().await.unwrap();
        assert_eq!(pair.conn_id, 1);
        let (_inner, rest) = r.into_parts();
        assert_eq!(&rest[..], b"GET / HTTP/1.1\r\n");
    }
}
