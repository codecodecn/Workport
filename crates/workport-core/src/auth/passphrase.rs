use argon2::{
    Argon2,
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString, rand_core::OsRng},
};

use crate::error::{Result, WorkportError};

pub const MIN_PASSPHRASE_LEN: usize = 10;

/// Hash a master passphrase with Argon2id (minimum length >= 10).
pub fn hash_passphrase(passphrase: &str) -> Result<String> {
    if passphrase.chars().count() < MIN_PASSPHRASE_LEN {
        return Err(WorkportError::InvalidConfig(format!(
            "Master passphrase must be at least {MIN_PASSPHRASE_LEN} characters"
        )));
    }
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    let hash = argon2
        .hash_password(passphrase.as_bytes(), &salt)
        .map_err(|e| WorkportError::InvalidConfig(format!("Failed to hash passphrase: {e}")))?;
    Ok(hash.to_string())
}

/// Verify a master passphrase against its Argon2id hash.
pub fn verify_passphrase(passphrase: &str, encoded_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(encoded_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(passphrase.as_bytes(), &parsed)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passphrase_hash_and_verify() {
        assert!(hash_passphrase("short").is_err());
        let h = hash_passphrase("correct-horse-battery").unwrap();
        assert!(verify_passphrase("correct-horse-battery", &h));
        assert!(!verify_passphrase("wrong-passphrase-123", &h));
    }
}
