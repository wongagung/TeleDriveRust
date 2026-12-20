use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use rand::RngCore;
use scrypt::{Params as ScryptParams, scrypt};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::error::{CoreError, Result};

const SHARE_MAGIC: &[u8; 8] = b"GDSHARE1";
const MAX_SHARE_BUNDLE_BYTES: usize = 1024 * 1024; // 1 MiB cap to prevent OOM on untrusted files

/// Portable 0-byte file pointer bundle (`.gdshare`) for sharing Telegram cloud files
/// between GramDrive users without re-uploading.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareBundle {
    pub version: u32,
    pub file_name: String,
    pub size: u64,
    pub sha256: Option<String>,
    pub mime_type: Option<String>,
    pub compressed: bool,
    pub encrypted: bool,
    pub encryption_nonce_hex: Option<String>,
    /// `(part_index, offset, size, telegram_channel_id, telegram_message_id)`
    pub parts: Vec<(u32, u64, u64, i64, i32)>,
}

/// Encrypt a `ShareBundle` with a user-chosen share password (`scrypt` + `AES-256-GCM`).
/// Output format: `GDSHARE1` || 16-byte salt || 12-byte nonce || ciphertext+tag.
pub fn export_share_bundle(bundle: &ShareBundle, share_password: &str) -> Result<Vec<u8>> {
    if share_password.trim().is_empty() {
        return Err(CoreError::Crypto(
            "share password cannot be empty".into(),
        ));
    }
    let json = serde_json::to_vec(bundle)?;
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    let mut rng = rand::thread_rng();
    rng.fill_bytes(&mut salt);
    rng.fill_bytes(&mut nonce_bytes);

    let mut key = derive_share_key(share_password, &salt)?;
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|e| CoreError::Crypto(format!("invalid share key: {e}")))?;
    key.zeroize();
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), json.as_slice())
        .map_err(|e| CoreError::Crypto(format!("share encrypt failed: {e}")))?;

    let mut out = Vec::with_capacity(SHARE_MAGIC.len() + 16 + 12 + ciphertext.len());
    out.extend_from_slice(SHARE_MAGIC);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypt and parse a `.gdshare` file using the share password.
pub fn import_share_bundle(data: &[u8], share_password: &str) -> Result<ShareBundle> {
    if data.len() > MAX_SHARE_BUNDLE_BYTES {
        return Err(CoreError::Crypto(
            ".gdshare file exceeds maximum allowed size (1 MiB)".into(),
        ));
    }
    if data.len() <= SHARE_MAGIC.len() + 16 + 12 || &data[..8] != SHARE_MAGIC {
        return Err(CoreError::Crypto(
            "invalid .gdshare file header".into(),
        ));
    }
    let salt = &data[8..24];
    let nonce_bytes = &data[24..36];
    let ciphertext = &data[36..];

    let mut key = derive_share_key(share_password, salt)?;
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|e| CoreError::Crypto(format!("invalid share key: {e}")))?;
    key.zeroize();
    let plaintext = cipher
        .decrypt(Nonce::from_slice(nonce_bytes), ciphertext)
        .map_err(|_| CoreError::Crypto("wrong share password or corrupted .gdshare file".into()))?;

    let bundle: ShareBundle = serde_json::from_slice(&plaintext)?;
    if bundle.version != 1 {
        return Err(CoreError::Crypto(format!(
            "unsupported .gdshare version: {}",
            bundle.version
        )));
    }
    let trimmed_name = bundle.file_name.trim();
    if trimmed_name.is_empty()
        || trimmed_name == "."
        || trimmed_name == ".."
        || trimmed_name.contains('/')
        || trimmed_name.contains('\\')
        || trimmed_name.contains('\0')
    {
        return Err(CoreError::InvalidPath(bundle.file_name));
    }
    if bundle.parts.is_empty() {
        return Err(CoreError::Crypto(
            ".gdshare bundle contains no Telegram file parts".into(),
        ));
    }
    Ok(bundle)
}

fn derive_share_key(password: &str, salt: &[u8]) -> Result<[u8; 32]> {
    let params = ScryptParams::new(14, 8, 1, 32)
        .map_err(|e| CoreError::Crypto(format!("scrypt params error: {e}")))?;
    let mut key = [0u8; 32];
    scrypt(password.as_bytes(), salt, &params, &mut key)
        .map_err(|e| CoreError::Crypto(format!("scrypt failed: {e}")))?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn share_bundle_roundtrip_and_wrong_password() {
        let bundle = ShareBundle {
            version: 1,
            file_name: "demo.mp4".to_string(),
            size: 1_234_567,
            sha256: Some("abc123".to_string()),
            mime_type: Some("video/mp4".to_string()),
            compressed: false,
            encrypted: false,
            encryption_nonce_hex: None,
            parts: vec![(0, 0, 1_234_567, -10012345, 77)],
        };
        let encoded = export_share_bundle(&bundle, "share-pass-42").unwrap();
        let decoded = import_share_bundle(&encoded, "share-pass-42").unwrap();
        assert_eq!(decoded.file_name, "demo.mp4");
        assert_eq!(decoded.parts.len(), 1);
        assert!(import_share_bundle(&encoded, "wrong-pass").is_err());
    }
}
