use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::error::{Result, WorkportError};

type HmacSha256 = Hmac<Sha256>;

const KEYRING_SERVICE: &str = "dev.workport.desktop";
const KEYRING_ACCOUNT: &str = "master-hmac-key";

/// Provides a 32-byte HMAC master key for config integrity checks and SQLite token digests.
pub trait SecretProvider: Send + Sync {
    fn get_or_create_hmac_key(&self) -> Result<[u8; 32]>;
}

/// OS keyring-backed secret provider (macOS Keychain / Windows Credential Manager / Linux Secret Service).
pub struct KeyringSecretProvider {
    service: String,
    account: String,
}

impl Default for KeyringSecretProvider {
    fn default() -> Self {
        Self {
            service: KEYRING_SERVICE.to_string(),
            account: KEYRING_ACCOUNT.to_string(),
        }
    }
}

impl KeyringSecretProvider {
    pub fn new(service: impl Into<String>, account: impl Into<String>) -> Self {
        Self {
            service: service.into(),
            account: account.into(),
        }
    }
}

impl SecretProvider for KeyringSecretProvider {
    fn get_or_create_hmac_key(&self) -> Result<[u8; 32]> {
        let entry = keyring::Entry::new(&self.service, &self.account)
            .map_err(|e| WorkportError::Keyring(e.to_string()))?;

        match entry.get_password() {
            Ok(encoded) => {
                let bytes = hex::decode(encoded.trim())
                    .map_err(|e| WorkportError::Keyring(format!("Failed to decode keyring secret: {e}")))?;
                let key: [u8; 32] = bytes
                    .try_into()
                    .map_err(|_| WorkportError::Keyring("Invalid keyring secret length".into()))?;
                Ok(key)
            }
            Err(keyring::Error::NoEntry) => {
                let mut key = [0u8; 32];
                rand::thread_rng().fill_bytes(&mut key);
                entry
                    .set_password(&hex::encode(key))
                    .map_err(|e| WorkportError::Keyring(format!("Failed to write keyring secret: {e}")))?;
                Ok(key)
            }
            Err(e) => Err(WorkportError::Keyring(e.to_string())),
        }
    }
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
}
