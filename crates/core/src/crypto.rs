use aes::Aes256;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use ctr::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use rand::RngCore;
use scrypt::{Params as ScryptParams, scrypt};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{CoreError, Result};

type Aes256Ctr = ctr::Ctr128BE<Aes256>;

/// 256-bit random master key held only in memory (zeroized on drop).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterKey {
    bytes: [u8; 32],
}

impl MasterKey {
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        Self { bytes }
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }
}

/// Password-protected master key persisted in config/index.
/// Uses scrypt(N=2^15, r=8, p=1) -> 32-byte KEK -> AES-256-GCM wrap.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WrappedMasterKey {
    pub salt_hex: String,
    pub nonce_hex: String,
    pub ciphertext_hex: String,
}

impl WrappedMasterKey {
    pub fn wrap(master: &MasterKey, password: &str) -> Result<Self> {
        let mut salt = [0u8; 16];
        let mut nonce_bytes = [0u8; 12];
        let mut rng = rand::thread_rng();
        rng.fill_bytes(&mut salt);
        rng.fill_bytes(&mut nonce_bytes);

        let kek = derive_kek(password, &salt)?;
        let cipher = Aes256Gcm::new_from_slice(&kek)
            .map_err(|e| CoreError::Crypto(format!("invalid KEK: {e}")))?;
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(nonce, master.as_bytes().as_slice())
            .map_err(|e| CoreError::Crypto(format!("key wrap failed: {e}")))?;

        Ok(Self {
            salt_hex: hex::encode(salt),
            nonce_hex: hex::encode(nonce_bytes),
            ciphertext_hex: hex::encode(ciphertext),
        })
    }

    pub fn unwrap(&self, password: &str) -> Result<MasterKey> {
        let salt = hex::decode(&self.salt_hex)
            .map_err(|e| CoreError::Crypto(format!("invalid salt hex: {e}")))?;
        let nonce_bytes = hex::decode(&self.nonce_hex)
            .map_err(|e| CoreError::Crypto(format!("invalid nonce hex: {e}")))?;
        let ciphertext = hex::decode(&self.ciphertext_hex)
            .map_err(|e| CoreError::Crypto(format!("invalid ciphertext hex: {e}")))?;

        if nonce_bytes.len() != 12 {
            return Err(CoreError::Crypto("invalid GCM nonce length".into()));
        }

        let kek = derive_kek(password, &salt)?;
        let cipher = Aes256Gcm::new_from_slice(&kek)
            .map_err(|e| CoreError::Crypto(format!("invalid KEK: {e}")))?;
        let nonce = Nonce::from_slice(&nonce_bytes);
        let plaintext = cipher
            .decrypt(nonce, ciphertext.as_slice())
            .map_err(|_| CoreError::Crypto("wrong password or corrupted key".into()))?;

        if plaintext.len() != 32 {
            return Err(CoreError::Crypto("unwrapped key has invalid length".into()));
        }

        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&plaintext);
        Ok(MasterKey::from_bytes(bytes))
    }
}

fn derive_kek(password: &str, salt: &[u8]) -> Result<[u8; 32]> {
    let params = ScryptParams::new(15, 8, 1, 32)
        .map_err(|e| CoreError::Crypto(format!("scrypt params error: {e}")))?;
    let mut kek = [0u8; 32];
    scrypt(password.as_bytes(), salt, &params, &mut kek)
        .map_err(|e| CoreError::Crypto(format!("scrypt failed: {e}")))?;
    Ok(kek)
}

/// Generate a fresh 16-byte IV/nonce for per-file AES-256-CTR encryption.
pub fn generate_file_nonce() -> [u8; 16] {
    let mut iv = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut iv);
    iv
}

/// Encrypt or decrypt a byte slice at an arbitrary `byte_offset` in a file
/// using AES-256-CTR. Because CTR mode is seekable, video playback and
/// thumbnail extraction can read any slice without downloading the entire file.
pub fn apply_ctr_at_offset(
    master_key: &MasterKey,
    file_nonce: &[u8; 16],
    byte_offset: u64,
    buffer: &mut [u8],
) -> Result<()> {
    let mut cipher = Aes256Ctr::new(master_key.as_bytes().into(), file_nonce.into());
    cipher
        .try_seek(byte_offset)
        .map_err(|e| CoreError::Crypto(format!("CTR seek failed at {byte_offset}: {e}")))?;
    cipher.apply_keystream(buffer);
    Ok(())
}

const GCM_BLOB_MAGIC: &[u8; 8] = b"T2DENC1\0";

/// Encrypt an arbitrary byte payload (such as the sync index snapshot) with AES-256-GCM.
/// Output format: `b"T2DENC1\0" || 12-byte nonce || ciphertext+tag`.
pub fn encrypt_blob_gcm(master_key: &MasterKey, plaintext: &[u8]) -> Result<Vec<u8>> {
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let cipher = Aes256Gcm::new_from_slice(master_key.as_bytes())
        .map_err(|e| CoreError::Crypto(format!("invalid master key: {e}")))?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), plaintext)
        .map_err(|e| CoreError::Crypto(format!("GCM encrypt failed: {e}")))?;
    let mut out = Vec::with_capacity(GCM_BLOB_MAGIC.len() + nonce_bytes.len() + ciphertext.len());
    out.extend_from_slice(GCM_BLOB_MAGIC);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Check whether a byte slice is an encrypted `T2DENC1` AES-256-GCM blob.
pub fn is_encrypted_blob(data: &[u8]) -> bool {
    data.len() > GCM_BLOB_MAGIC.len() + 12 && &data[..8] == GCM_BLOB_MAGIC
}

/// Decrypt a `T2DENC1` AES-256-GCM blob produced by `encrypt_blob_gcm`.
pub fn decrypt_blob_gcm(master_key: &MasterKey, data: &[u8]) -> Result<Vec<u8>> {
    if !is_encrypted_blob(data) {
        return Err(CoreError::Crypto("invalid encrypted blob header".into()));
    }
    let nonce = Nonce::from_slice(&data[8..20]);
    let ciphertext = &data[20..];
    let cipher = Aes256Gcm::new_from_slice(master_key.as_bytes())
        .map_err(|e| CoreError::Crypto(format!("invalid master key: {e}")))?;
    cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| CoreError::Crypto("failed to decrypt snapshot (wrong master key?)".into()))
}

/// Export a human-readable Recovery Key with a 2-byte SHA-256 checksum:
/// `T2D-XXXX-XXXX-...` (34 bytes = 68 hex chars = 17 groups of 4).
pub fn export_recovery_key(master_key: &MasterKey) -> String {
    let mut payload = Vec::with_capacity(34);
    payload.extend_from_slice(master_key.as_bytes());
    let hash = Sha256::digest(master_key.as_bytes());
    payload.push(hash[0]);
    payload.push(hash[1]);

    let hex_upper = hex::encode_upper(&payload);
    let mut out = String::from("T2D");
    for chunk in hex_upper.as_bytes().chunks(4) {
        out.push('-');
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
    }
    out
}

/// Parse and verify a Recovery Key exported by `export_recovery_key`.
pub fn import_recovery_key(code: &str) -> Result<MasterKey> {
    let cleaned: String = code
        .trim()
        .strip_prefix("T2D")
        .or_else(|| code.trim().strip_prefix("t2d"))
        .unwrap_or(code.trim())
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect();

    let decoded = hex::decode(&cleaned)
        .map_err(|_| CoreError::Crypto("invalid recovery key format".into()))?;
    if decoded.len() != 34 {
        return Err(CoreError::Crypto(
            "invalid recovery key length (expected 68 hex chars)".into(),
        ));
    }

    let key_slice = &decoded[..32];
    let hash = Sha256::digest(key_slice);
    if decoded[32] != hash[0] || decoded[33] != hash[1] {
        return Err(CoreError::Crypto(
            "recovery key checksum mismatch (check for typos)".into(),
        ));
    }

    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(key_slice);
    Ok(MasterKey::from_bytes(bytes))
}

/// Recover a `MasterKey` from a Recovery Key and re-wrap it with a new password.
pub fn rewrap_with_recovery_key(
    recovery_code: &str,
    new_password: &str,
) -> Result<(MasterKey, WrappedMasterKey)> {
    let mk = import_recovery_key(recovery_code)?;
    let wrapped = WrappedMasterKey::wrap(&mk, new_password)?;
    Ok((mk, wrapped))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_and_unwrap_master_key() {
        let key = MasterKey::generate();
        let wrapped = WrappedMasterKey::wrap(&key, "super-secret-pass").unwrap();
        let restored = wrapped.unwrap("super-secret-pass").unwrap();
        assert_eq!(key.as_bytes(), restored.as_bytes());
    }

    #[test]
    fn wrong_password_rejected() {
        let key = MasterKey::generate();
        let wrapped = WrappedMasterKey::wrap(&key, "correct-password").unwrap();
        let err = wrapped.unwrap("wrong-password");
        assert!(err.is_err());
    }

    #[test]
    fn ctr_random_access_seek_matches_full_stream() {
        let key = MasterKey::generate();
        let nonce = generate_file_nonce();
        let plaintext: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();

        let mut ciphertext = plaintext.clone();
        apply_ctr_at_offset(&key, &nonce, 0, &mut ciphertext).unwrap();
        assert_ne!(ciphertext, plaintext);

        // Decrypt only slice [1003..1777] directly via seek
        let offset = 1003usize;
        let end = 1777usize;
        let mut slice = ciphertext[offset..end].to_vec();
        apply_ctr_at_offset(&key, &nonce, offset as u64, &mut slice).unwrap();
        assert_eq!(slice, plaintext[offset..end]);
    }

    #[test]
    fn gcm_blob_roundtrip_and_tamper_detection() {
        let key = MasterKey::generate();
        let data = b"{\"version\":1,\"files\":[]}";
        let enc = encrypt_blob_gcm(&key, data).unwrap();
        assert!(is_encrypted_blob(&enc));
        let dec = decrypt_blob_gcm(&key, &enc).unwrap();
        assert_eq!(dec, data);

        let wrong_key = MasterKey::generate();
        assert!(decrypt_blob_gcm(&wrong_key, &enc).is_err());
    }

    #[test]
    fn recovery_key_roundtrip_and_checksum_validation() {
        let key = MasterKey::generate();
        let code = export_recovery_key(&key);
        assert!(code.starts_with("T2D-"));

        let restored = import_recovery_key(&code).unwrap();
        assert_eq!(key.as_bytes(), restored.as_bytes());

        // Typo in last char must fail checksum
        let mut bad = code.clone();
        let replacement = if bad.ends_with('0') { '1' } else { '0' };
        bad.pop();
        bad.push(replacement);
        assert!(import_recovery_key(&bad).is_err());

        // Rewrap with new password
        let (mk2, wrapped2) = rewrap_with_recovery_key(&code, "new-pass-2026").unwrap();
        assert_eq!(mk2.as_bytes(), key.as_bytes());
        let unwrapped = wrapped2.unwrap("new-pass-2026").unwrap();
        assert_eq!(unwrapped.as_bytes(), key.as_bytes());
    }
}
