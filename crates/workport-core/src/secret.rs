use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::config::atomic_write_0600;
use crate::error::{Result, WorkportError};

type HmacSha256 = Hmac<Sha256>;

#[cfg(feature = "keyring")]
const KEYRING_SERVICE: &str = "dev.workport.desktop";
#[cfg(feature = "keyring")]
const KEYRING_ACCOUNT: &str = "master-hmac-key";

/// Provides a 32-byte HMAC master key for config integrity checks and SQLite token digests.
pub trait SecretProvider: Send + Sync {
    fn get_or_create_hmac_key(&self) -> Result<[u8; 32]>;
}

/// OS keyring-backed secret provider (macOS Keychain / Windows Credential Manager / Linux Secret Service).
///
/// Caches the loaded key in memory for the lifetime of the provider so that
/// subsequent config/rule reads and writes do not repeatedly hit the OS keyring.
#[cfg(feature = "keyring")]
pub struct KeyringSecretProvider {
    service: String,
    account: String,
    cached_key: Mutex<Option<[u8; 32]>>,
}

#[cfg(feature = "keyring")]
impl Default for KeyringSecretProvider {
    fn default() -> Self {
        Self {
            service: KEYRING_SERVICE.to_string(),
            account: KEYRING_ACCOUNT.to_string(),
            cached_key: Mutex::new(None),
        }
    }
}

#[cfg(feature = "keyring")]
impl KeyringSecretProvider {
    pub fn new(service: impl Into<String>, account: impl Into<String>) -> Self {
        Self {
            service: service.into(),
            account: account.into(),
            cached_key: Mutex::new(None),
        }
    }

    /// Read an existing key from the OS keyring without creating a new entry if absent.
    pub fn try_get_existing_key(&self) -> Result<Option<[u8; 32]>> {
        let mut cache = self
            .cached_key
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(key) = *cache {
            return Ok(Some(key));
        }

        let entry = keyring::Entry::new(&self.service, &self.account)
            .map_err(|e| WorkportError::Keyring(e.to_string()))?;

        match entry.get_password() {
            Ok(encoded) => {
                let key = decode_hex_key(&encoded)?;
                *cache = Some(key);
                Ok(Some(key))
            }
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(WorkportError::Keyring(e.to_string())),
        }
    }
}

#[cfg(feature = "keyring")]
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

/// File-backed secret provider (0600 permissions inside ~/.workport, which is 0700 and hard-locked),
/// avoiding repeated macOS Keychain ACL prompts on unsigned/ad-hoc or recompiled binaries.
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

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Persist a specific HMAC key to disk with 0600 permissions and update the in-memory cache.
    pub fn store_key(&self, key: [u8; 32]) -> Result<()> {
        let mut cache = self
            .cached_key
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        atomic_write_0600(&self.path, hex::encode(key).as_bytes())?;
        *cache = Some(key);
        Ok(())
    }

    /// Load the HMAC key from `self.path`, performing a one-time migration if needed:
    /// 1. If `self.path` already exists, read it directly without touching the OS keyring.
    /// 2. If a `legacy_file` (e.g. `dev-hmac.key`) exists and is valid, migrate it to `self.path`.
    /// 3. If `has_existing_state` is true (existing config/rules/db), attempt a one-time read
    ///    from `load_legacy_keyring`; if found, persist it to `self.path`.
    /// 4. Otherwise (fresh install or no keyring entry), generate and persist a new random key.
    pub fn load_or_migrate_hmac_key<F>(
        &self,
        legacy_file: Option<&Path>,
        has_existing_state: bool,
        load_legacy_keyring: F,
    ) -> Result<[u8; 32]>
    where
        F: FnOnce() -> Result<Option<[u8; 32]>>,
    {
        let mut cache = self
            .cached_key
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(key) = *cache {
            return Ok(key);
        }

        if self.path.exists() {
            let encoded = fs::read_to_string(&self.path)?;
            let key = decode_hex_key(&encoded)?;
            *cache = Some(key);
            return Ok(key);
        }

        if let Some(legacy_path) = legacy_file {
            if legacy_path.exists() {
                if let Ok(encoded) = fs::read_to_string(legacy_path) {
                    if let Ok(key) = decode_hex_key(&encoded) {
                        atomic_write_0600(&self.path, hex::encode(key).as_bytes())?;
                        *cache = Some(key);
                        return Ok(key);
                    }
                }
            }
        }

        if has_existing_state {
            if let Some(key) = load_legacy_keyring()? {
                atomic_write_0600(&self.path, hex::encode(key).as_bytes())?;
                *cache = Some(key);
                return Ok(key);
            }
        }

        let mut key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut key);
        atomic_write_0600(&self.path, hex::encode(key).as_bytes())?;
        *cache = Some(key);
        Ok(key)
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

    #[test]
    fn migration_skips_keyring_on_fresh_install_and_when_file_exists() {
        let dir = tempfile::tempdir().unwrap();
        let master_path = dir.path().join("master.key");

        // Fresh install (has_existing_state = false): must never touch keyring.
        let provider = FileSecretProvider::new(&master_path);
        let mut keyring_called = false;
        let key1 = provider
            .load_or_migrate_hmac_key(None, false, || {
                keyring_called = true;
                Ok(None)
            })
            .unwrap();
        assert!(!keyring_called);
        assert!(master_path.exists());

        // Subsequent startup with master.key present: must never touch keyring even with existing state.
        let provider2 = FileSecretProvider::new(&master_path);
        let key2 = provider2
            .load_or_migrate_hmac_key(None, true, || {
                keyring_called = true;
                Ok(None)
            })
            .unwrap();
        assert!(!keyring_called);
        assert_eq!(key1, key2);
    }

    #[test]
    fn migration_imports_existing_keyring_key_once() {
        let dir = tempfile::tempdir().unwrap();
        let master_path = dir.path().join("master.key");
        let legacy_key = [0x42u8; 32];

        let provider = FileSecretProvider::new(&master_path);
        let mut keyring_calls = 0usize;
        let migrated = provider
            .load_or_migrate_hmac_key(None, true, || {
                keyring_calls += 1;
                Ok(Some(legacy_key))
            })
            .unwrap();
        assert_eq!(keyring_calls, 1);
        assert_eq!(migrated, legacy_key);
        assert!(master_path.exists());

        // Next startup reads master.key directly without hitting keyring again.
        let provider2 = FileSecretProvider::new(&master_path);
        let loaded = provider2
            .load_or_migrate_hmac_key(None, true, || {
                keyring_calls += 1;
                Ok(Some([0x99u8; 32]))
            })
            .unwrap();
        assert_eq!(keyring_calls, 1);
        assert_eq!(loaded, legacy_key);
    }

    #[test]
    fn migration_prefers_legacy_dev_file_over_keyring() {
        let dir = tempfile::tempdir().unwrap();
        let master_path = dir.path().join("master.key");
        let legacy_dev_path = dir.path().join("dev-hmac.key");
        let dev_key = [0x11u8; 32];
        atomic_write_0600(&legacy_dev_path, hex::encode(dev_key).as_bytes()).unwrap();

        let provider = FileSecretProvider::new(&master_path);
        let mut keyring_called = false;
        let migrated = provider
            .load_or_migrate_hmac_key(Some(&legacy_dev_path), true, || {
                keyring_called = true;
                Ok(Some([0x99u8; 32]))
            })
            .unwrap();
        assert!(!keyring_called);
        assert_eq!(migrated, dev_key);
        assert!(master_path.exists());
    }

    #[test]
    fn migration_does_not_overwrite_when_keyring_read_fails() {
        let dir = tempfile::tempdir().unwrap();
        let master_path = dir.path().join("master.key");

        let provider = FileSecretProvider::new(&master_path);
        let err = provider.load_or_migrate_hmac_key(None, true, || {
            Err(WorkportError::Keyring("user denied".into()))
        });
        assert!(err.is_err());
        assert!(!master_path.exists());
    }
}
