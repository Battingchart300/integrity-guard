//! Streaming SHA-256 using the upstream sha2 implementation.

use sha2::{Digest, Sha256};
use std::io::{self, Read};

const BUFFER_SIZE: usize = 65_536;

/// Hash a stream without retaining its contents; return its digest and byte count.
///
/// # Errors
/// Returns a read error, invalid read length, or byte-count overflow.
pub fn sha256_reader(mut reader: impl Read) -> io::Result<(String, u64)> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; BUFFER_SIZE];
    let mut total = 0_u64;
    loop {
        let count = match reader.read(&mut buffer) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if count == 0 {
            break;
        }
        let chunk = buffer.get(..count).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "Invalid reader byte count")
        })?;
        let bytes = u64::try_from(count).map_err(io::Error::other)?;
        total = total
            .checked_add(bytes)
            .ok_or_else(|| io::Error::other("Byte count overflow"))?;
        hasher.update(chunk);
    }
    Ok((format!("{:x}", hasher.finalize()), total))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_byte_count_and_digest_match() -> io::Result<()> {
        let (hash, count) = sha256_reader(b"abc".as_slice())?;
        assert_eq!(count, 3);
        assert_eq!(
            hash,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        Ok(())
    }
}
