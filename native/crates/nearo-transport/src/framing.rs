use nearo_protocol::{
    ChunkHeader, ControlMessage, MAX_CONTROL_FRAME_BYTES, ProtocolError, decode_control,
    encode_control,
};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const MAX_CHUNK_FRAME_BYTES: usize = 16 * 1024 * 1024;

pub async fn write_control(
    writer: &mut (impl AsyncWrite + Unpin),
    message: &ControlMessage,
) -> Result<(), FramingError> {
    let frame = encode_control(message)?;
    writer.write_all(&frame).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_control(
    reader: &mut (impl AsyncRead + Unpin),
) -> Result<ControlMessage, FramingError> {
    let frame = read_frame(reader, MAX_CONTROL_FRAME_BYTES).await?;
    Ok(decode_control(&frame)?)
}

pub async fn write_chunk(
    writer: &mut (impl AsyncWrite + Unpin),
    header: &ChunkHeader,
    bytes: &[u8],
) -> Result<(), FramingError> {
    if bytes.len() != header.encoded_length as usize {
        return Err(FramingError::ChunkLengthMismatch {
            declared: header.encoded_length as usize,
            actual: bytes.len(),
        });
    }
    if bytes.len() > MAX_CHUNK_FRAME_BYTES {
        return Err(FramingError::FrameTooLarge(bytes.len()));
    }
    write_control(writer, &ControlMessage::ChunkReady(header.clone())).await?;
    writer.write_all(bytes).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads the payload announced by an already-decoded [`ChunkHeader`].
///
/// Callers that know the negotiated chunk size should bound `encoded_length`
/// against it before calling; this only enforces the absolute frame ceiling.
pub async fn read_chunk_payload(
    reader: &mut (impl AsyncRead + Unpin),
    header: &ChunkHeader,
) -> Result<Vec<u8>, FramingError> {
    let length = header.encoded_length as usize;
    if length > MAX_CHUNK_FRAME_BYTES {
        return Err(FramingError::FrameTooLarge(length));
    }
    let mut bytes = vec![0_u8; length];
    reader.read_exact(&mut bytes).await?;
    Ok(bytes)
}

pub async fn read_chunk(
    reader: &mut (impl AsyncRead + Unpin),
) -> Result<(ChunkHeader, Vec<u8>), FramingError> {
    let ControlMessage::ChunkReady(header) = read_control(reader).await? else {
        return Err(FramingError::ExpectedChunkHeader);
    };
    let bytes = read_chunk_payload(reader, &header).await?;
    Ok((header, bytes))
}

async fn read_frame(
    reader: &mut (impl AsyncRead + Unpin),
    maximum: usize,
) -> Result<Vec<u8>, FramingError> {
    let mut length_bytes = [0_u8; 4];
    reader.read_exact(&mut length_bytes).await?;
    let length = u32::from_be_bytes(length_bytes) as usize;
    if length > maximum {
        return Err(FramingError::FrameTooLarge(length));
    }
    let mut frame = Vec::with_capacity(length + 4);
    frame.extend_from_slice(&length_bytes);
    frame.resize(length + 4, 0);
    reader.read_exact(&mut frame[4..]).await?;
    Ok(frame)
}

#[derive(Debug, Error)]
pub enum FramingError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),
    #[error("frame is too large: {0} bytes")]
    FrameTooLarge(usize),
    #[error("expected a chunk header control message")]
    ExpectedChunkHeader,
    #[error("chunk declared {declared} bytes but contained {actual}")]
    ChunkLengthMismatch { declared: usize, actual: usize },
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[tokio::test]
    async fn chunk_frame_round_trips() {
        let (mut sender, mut receiver) = tokio::io::duplex(1024);
        let header = ChunkHeader {
            session_id: Uuid::now_v7(),
            file_id: Uuid::now_v7(),
            chunk_index: 3,
            encoded_length: 7,
        };
        let expected = header.clone();
        let sending = tokio::spawn(async move {
            write_chunk(&mut sender, &header, b"payload")
                .await
                .expect("write chunk");
        });
        let (actual_header, bytes) = read_chunk(&mut receiver).await.expect("read chunk");
        sending.await.expect("sender task");
        assert_eq!(actual_header, expected);
        assert_eq!(bytes, b"payload");
    }
}
