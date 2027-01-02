//! Bounded framing for the local Windows helper pipe. A caller must keep a
//! frame read alive until completion; the transport owns a dedicated reader.
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const MAX_FRAME: usize = 1500 + 256;
pub const PACKET: u8 = 1;
pub const READY: u8 = 2;
#[cfg(target_os = "windows")]
pub const ERROR: u8 = 3;

pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<(u8, Vec<u8>)> {
    let mut header = [0u8; 3];
    reader.read_exact(&mut header).await?;
    let len = u16::from_le_bytes([header[1], header[2]]) as usize;
    if len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized helper frame",
        ));
    }
    let mut data = vec![0u8; len];
    reader.read_exact(&mut data).await?;
    Ok((header[0], data))
}

pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    kind: u8,
    data: &[u8],
) -> io::Result<()> {
    if data.len() > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "oversized helper frame",
        ));
    }
    let mut frame = Vec::with_capacity(data.len() + 3);
    frame.push(kind);
    frame.extend_from_slice(&(data.len() as u16).to_le_bytes());
    frame.extend_from_slice(data);
    writer.write_all(&frame).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn fragmented_bidirectional_packets_keep_frame_boundaries() {
        let (mut left, mut right) = tokio::io::duplex(64);
        let outbound = tokio::spawn(async move {
            // Force both directions to interleave while each header/payload is partial.
            left.write_all(&[PACKET, 5]).await.unwrap();
            tokio::task::yield_now().await;
            left.write_all(&[0, 1, 2]).await.unwrap();
            tokio::task::yield_now().await;
            left.write_all(&[3, 4, 5]).await.unwrap();
            write_frame(&mut left, PACKET, &[6, 7, 8]).await.unwrap();
            assert_eq!(
                read_frame(&mut left).await.unwrap(),
                (READY, b"ok".to_vec())
            );
        });
        assert_eq!(
            read_frame(&mut right).await.unwrap(),
            (PACKET, vec![1, 2, 3, 4, 5])
        );
        write_frame(&mut right, READY, b"ok").await.unwrap();
        assert_eq!(
            read_frame(&mut right).await.unwrap(),
            (PACKET, vec![6, 7, 8])
        );
        outbound.await.unwrap();
    }

    #[tokio::test]
    async fn oversized_frame_is_rejected_before_payload_allocation() {
        let (mut left, mut right) = tokio::io::duplex(8);
        left.write_all(&[PACKET, 0xff, 0xff]).await.unwrap();
        assert_eq!(
            read_frame(&mut right).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
