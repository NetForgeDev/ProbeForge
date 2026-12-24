use std::path::Path;

use nf_core::{CoreError, CoreResult};
use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;

/// Computes the lowercase hex SHA-256 digest of a file without loading it fully into RAM.
pub async fn sha256_file(path: &Path) -> CoreResult<String> {
    let mut file = tokio::fs::File::open(path).await?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16 * 1024];

    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }

    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        hex.push_str(&format!("{byte:02x}"));
    }
    Ok(hex)
}

/// Verifies that `path` matches `expected_hex` (case-insensitive SHA-256).
pub async fn verify_sha256(path: &Path, expected_hex: &str) -> CoreResult<()> {
    let expected = expected_hex.trim().to_ascii_lowercase();
    let actual = sha256_file(path).await?;
    if actual != expected {
        return Err(CoreError::ChecksumMismatch { expected, actual });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn verifies_known_sha256_digest() -> CoreResult<()> {
        let tmp = std::env::temp_dir().join("probeforge-sha256-test.bin");
        tokio::fs::write(&tmp, b"abc").await?;
        // Known SHA-256("abc").
        let expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let res = verify_sha256(&tmp, expected).await;
        let _ = tokio::fs::remove_file(&tmp).await;
        assert!(res.is_ok());
        Ok(())
    }
}
