use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::config::atomic_write_0600;
use crate::error::{Result, WorkportError};

type HmacSha256 = Hmac<Sha256>;

const KEYRING_SERVICE: &str = "dev.workport.desktop";
const KEYRING_ACCOUNT: &str = "master-hmac-key";

/// Provides a 32-byte HMAC master key for config integrity checks and SQLite token digests.
pub trait SecretProvider: Send + Sync {
    fn get_or_create_hmac_key(&self) -> Result<[u8; 32]>;
}

/// OS keyring-backed secret provider (macOS Keychain / Windows Credential Manager / Linux Secret Service).
///
/// Caches the loaded key in memory for the lifetime of the provider so that
/// subsequent config/rule reads and writes do not repeatedly hit the OS keyring.
pub struct KeyringSecretProvider {
    service: String,
    account: String,
    cached_key: Mutex<Option<[u8; 32]>>,
}

impl Default for KeyringSecretProvider {
    fn default() -> Self {
        Self {
            service: KEYRING_SERVICE.to_string(),
            account: KEYRING_ACCOUNT.to_string(),
            cached_key: Mutex::new(None),
        }
    }
}

impl KeyringSecretProvider {
    pub fn new(service: impl Into<String>, account: impl Into<String>) -> Self {
        Self {
            service: service.into(),
            account: account.into(),
            cached_key: Mutex::new(None),
        }
    }
}

impl SecretProvider for KeyringSecretProvider {
    fn get_or_create_hmac_key(&self) -> Result<[u8; 32]> {
        let mut cache = self
            .cached_key
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(key) = *cache {
            return Ok(key);
        }

        let entry = keyring::Entry::new(&self.service, &self.account)
            .map_err(|e| WorkportError::Keyring(e.to_string()))?;

        let key = match entry.get_password() {
            Ok(encoded) => decode_hex_key(&encoded)?,
            Err(keyring::Error::NoEntry) => {
                let mut key = [0u8; 32];
                rand::thread_rng().fill_bytes(&mut key);
                entry
                    .set_password(&hex::encode(key))
                    .map_err(|e| WorkportError::Keyring(format!("Failed to write keyring secret: {e}")))?;
                key
            }
            Err(e) => return Err(WorkportError::Keyring(e.to_string())),
        };

        *cache = Some(key);
        Ok(key)
    }
}

/// File-backed secret provider (0600 permissions) for local development builds,
/// avoiding repeated macOS Keychain ACL prompts on unsigned/ad-hoc debug binaries.
pub struct FileSecretProvider {
    path: PathBuf,
    cached_key: Mutex<Option<[u8; 32]>>,
}

impl FileSecretProvider {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            cached_key: Mutex::new(None),
        }
    }
}

impl SecretProvider for FileSecretProvider {
    fn get_or_create_hmac_key(&self) -> Result<[u8; 32]> {
        let mut cache = self
            .cached_key
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(key) = *cache {
            return Ok(key);
        }

        let key = if self.path.exists() {
            let encoded = fs::read_to_string(&self.path)?;
            decode_hex_key(&encoded)?
        } else {
            let mut key = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut key);
            atomic_write_0600(&self.path, hex::encode(key).as_bytes())?;
            key
        };

        *cache = Some(key);
        Ok(key)
    }
}

fn decode_hex_key(encoded: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(encoded.trim())
        .map_err(|e| WorkportError::Keyring(format!("Failed to decode keyring secret: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| WorkportError::Keyring("Invalid keyring secret length".into()))
}

/// In-memory secret provider for unit tests or fallback when the OS keyring is unavailable.
#[derive(Clone)]
pub struct InMemorySecretProvider {
    key: [u8; 32],
}

impl InMemorySecretProvider {
    pub fn random() -> Self {
        let mut key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut key);
        Self { key }
    }

    pub fn from_bytes(key: [u8; 32]) -> Self {
        Self { key }
    }
}

impl SecretProvider for InMemorySecretProvider {
    fn get_or_create_hmac_key(&self) -> Result<[u8; 32]> {
        Ok(self.key)
    }
}

/// Compute HMAC-SHA256 and return a lowercase hex digest.
pub fn hmac_sha256_hex(key: &[u8; 32], data: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts keys of any length");
    mac.update(data);
    hex::encode(mac.finalize().into_bytes())
}

/// Verify an HMAC-SHA256 hex digest in constant time.
pub fn verify_hmac_sha256_hex(key: &[u8; 32], data: &[u8], expected_hex: &str) -> bool {
    let Ok(expected_bytes) = hex::decode(expected_hex.trim()) else {
        return false;
    };
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts keys of any length");
    mac.update(data);
    let actual_bytes = mac.finalize().into_bytes();
    actual_bytes.as_slice().ct_eq(expected_bytes.as_slice()).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_roundtrip_and_tamper_detection() {
        let provider = InMemorySecretProvider::random();
        let key = provider.get_or_create_hmac_key().unwrap();
        let payload = b"workport-test-payload";

        let sig = hmac_sha256_hex(&key, payload);
        assert!(verify_hmac_sha256_hex(&key, payload, &sig));
        assert!(!verify_hmac_sha256_hex(&key, b"tampered", &sig));
        assert!(!verify_hmac_sha256_hex(&key, payload, "deadbeef"));
    }

    #[test]
    fn file_secret_provider_persists_and_caches_key() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("dev-hmac.key");

        let provider1 = FileSecretProvider::new(&key_path);
        let key1 = provider1.get_or_create_hmac_key().unwrap();
        assert!(key_path.exists());

        // Subsequent calls hit the in-memory cache even if the file is removed.
        fs::remove_file(&key_path).unwrap();
        let key1_cached = provider1.get_or_create_hmac_key().unwrap();
        assert_eq!(key1, key1_cached);

        // Recreate and verify a fresh provider reads the persisted key from disk.
        let provider2 = FileSecretProvider::new(&key_path);
        let key2 = provider2.get_or_create_hmac_key().unwrap();
        let provider3 = FileSecretProvider::new(&key_path);
        let key3 = provider3.get_or_create_hmac_key().unwrap();
        assert_eq!(key2, key3);
    }
}
