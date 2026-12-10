//! Frames: a 4-byte little-endian length, then one `IpcMessage`
//! (design §4.1). Anything else closes the connection.

use std::time::Duration;

use prost::Message as _;
use rapport_protocol::v1::IpcMessage;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

use crate::{IpcError, MAX_FRAME_BYTES};

/// Once a frame has started, the rest must arrive within this time, so a
/// half-sent frame cannot hold a connection forever.
pub const FRAME_TIMEOUT: Duration = Duration::from_secs(10);

/// Reads one frame. `Ok(None)`: the other side closed the connection
/// between frames.
pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<IpcMessage>, IpcError> {
    let mut first = [0u8; 1];
    if r.read(&mut first).await? == 0 {
        return Ok(None);
    }
    let body = async {
        let mut rest = [0u8; 3];
        r.read_exact(&mut rest).await?;
        let n = u32::from_le_bytes([first[0], rest[0], rest[1], rest[2]]) as usize;
        if n == 0 {
            return Err(IpcError::Malformed("empty frame"));
        }
        if n > MAX_FRAME_BYTES {
            return Err(IpcError::TooLarge(n));
        }
        // Frames may carry secrets later (task 2.7): wipe the buffer.
        let mut buf = Zeroizing::new(vec![0u8; n]);
        r.read_exact(&mut buf).await?;
        IpcMessage::decode(buf.as_slice()).map_err(|_| IpcError::Malformed("not an IpcMessage"))
    };
    match tokio::time::timeout(FRAME_TIMEOUT, body).await {
        Ok(msg) => msg.map(Some),
        Err(_) => Err(IpcError::Timeout),
    }
}

/// Writes one frame.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    w: &mut W,
    msg: &IpcMessage,
) -> Result<(), IpcError> {
    let n = msg.encoded_len();
    if n == 0 {
        // An empty message encodes to nothing, which would read as a
        // malformed frame on the other side.
        return Err(IpcError::Malformed("empty message"));
    }
    if n > MAX_FRAME_BYTES {
        return Err(IpcError::TooLarge(n));
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(4 + n));
    // `n` is at most MAX_FRAME_BYTES, far below u32::MAX.
    buf.extend_from_slice(&u32::try_from(n).unwrap_or(u32::MAX).to_le_bytes());
    msg.encode(&mut *buf)
        .map_err(|_| IpcError::Malformed("encode"))?;
    w.write_all(&buf).await?;
    w.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rapport_protocol::v1::{GetStatus, IpcOk, ipc_message::Body};

    fn msg(id: u64) -> IpcMessage {
        IpcMessage {
            request_id: id,
            body: Some(Body::GetStatus(GetStatus {})),
        }
    }

    #[tokio::test]
    async fn round_trip_and_clean_close() {
        let (mut a, mut b) = tokio::io::duplex(1024);
        write_frame(&mut a, &msg(7)).await.unwrap();
        write_frame(
            &mut a,
            &IpcMessage {
                request_id: 0,
                body: Some(Body::Ok(IpcOk {})),
            },
        )
        .await
        .unwrap();
        drop(a);
        assert_eq!(read_frame(&mut b).await.unwrap(), Some(msg(7)));
        assert!(matches!(
            read_frame(&mut b).await.unwrap(),
            Some(IpcMessage {
                request_id: 0,
                body: Some(Body::Ok(_))
            })
        ));
        assert_eq!(read_frame(&mut b).await.unwrap(), None);
    }

    async fn raw(bytes: &[u8]) -> Result<Option<IpcMessage>, IpcError> {
        let (mut a, mut b) = tokio::io::duplex(MAX_FRAME_BYTES + 64);
        a.write_all(bytes).await.unwrap();
        drop(a);
        read_frame(&mut b).await
    }

    #[tokio::test]
    async fn bad_frames_are_errors() {
        assert!(matches!(
            raw(&[0, 0, 0, 0]).await,
            Err(IpcError::Malformed(_))
        ));
        let over = u32::try_from(MAX_FRAME_BYTES + 1).unwrap().to_le_bytes();
        assert!(matches!(raw(&over).await, Err(IpcError::TooLarge(n)) if n == MAX_FRAME_BYTES + 1));
        // Not a protobuf message: field 1 with wire type 7 does not exist.
        assert!(matches!(
            raw(&[1, 0, 0, 0, 0x0f]).await,
            Err(IpcError::Malformed(_))
        ));
        // Cut short inside the header and inside the body.
        assert!(matches!(raw(&[5, 0]).await, Err(IpcError::Io(_))));
        assert!(matches!(raw(&[5, 0, 0, 0, 8]).await, Err(IpcError::Io(_))));
    }

    #[tokio::test]
    async fn a_frame_of_exactly_the_limit_is_read() {
        // Field 1 (request_id) can't fill a frame; use unknown field 999 as
        // padding, which prost skips.
        let mut body = vec![0xba, 0x3e]; // field 999, wire type 2: (999 << 3) | 2 as a varint
        let pad = MAX_FRAME_BYTES - body.len() - 3;
        // 3-byte varint for `pad`.
        body.extend_from_slice(&[
            0x80 | (pad & 0x7f) as u8,
            0x80 | ((pad >> 7) & 0x7f) as u8,
            (pad >> 14) as u8,
        ]);
        body.resize(MAX_FRAME_BYTES, 0);
        let mut frame = u32::try_from(body.len()).unwrap().to_le_bytes().to_vec();
        frame.extend_from_slice(&body);
        assert!(matches!(
            raw(&frame).await,
            Ok(Some(IpcMessage {
                request_id: 0,
                body: None
            }))
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn a_stalled_frame_times_out() {
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&[9, 0, 0, 0, 1]).await.unwrap();
        // `a` stays open but sends nothing more.
        assert!(matches!(read_frame(&mut b).await, Err(IpcError::Timeout)));
        drop(a);
    }

    #[tokio::test]
    async fn oversized_and_empty_messages_are_not_written() {
        let (mut a, _b) = tokio::io::duplex(64);
        let empty = IpcMessage::default();
        assert!(matches!(
            write_frame(&mut a, &empty).await,
            Err(IpcError::Malformed(_))
        ));
        let big = IpcMessage {
            request_id: 1,
            body: Some(Body::PeerOut(rapport_protocol::v1::PeerEnvelope {
                session_id: vec![0; MAX_FRAME_BYTES],
                ..Default::default()
            })),
        };
        assert!(matches!(
            write_frame(&mut a, &big).await,
            Err(IpcError::TooLarge(_))
        ));
    }
}
