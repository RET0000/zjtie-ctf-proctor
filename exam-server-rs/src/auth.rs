use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

const PROCTOR_HASH_ROUNDS: usize = 60_000;

pub fn hash_token(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hex::encode(hasher.finalize())
}

fn derive_proctor_password_hash(password: &str, salt_hex: &str) -> String {
    let mut digest = [0u8; 32];
    let mut first = Sha256::new();
    first.update(salt_hex.as_bytes());
    first.update(b":");
    first.update(password.as_bytes());
    digest.copy_from_slice(&first.finalize());
    for _ in 1..PROCTOR_HASH_ROUNDS {
        let mut hasher = Sha256::new();
        hasher.update(digest);
        hasher.update(salt_hex.as_bytes());
        hasher.update(password.as_bytes());
        digest.copy_from_slice(&hasher.finalize());
    }
    hex::encode(digest)
}

pub fn hash_proctor_password(password: &str) -> (String, String) {
    let mut salt = [0u8; 16];
    rand::rng().fill_bytes(&mut salt);
    let salt_hex = hex::encode(salt);
    let hash_hex = derive_proctor_password_hash(password, &salt_hex);
    (salt_hex, hash_hex)
}

pub fn verify_proctor_password(password: &str, salt_hex: &str, expected_hash: &str) -> bool {
    if password.is_empty() || salt_hex.is_empty() || expected_hash.is_empty() {
        return false;
    }
    let computed = derive_proctor_password_hash(password, salt_hex);
    timing_safe_equal_str(&computed, expected_hash)
}

pub fn timing_safe_equal_str(a: &str, b: &str) -> bool {
    let left_bytes = a.as_bytes();
    let right_bytes = b.as_bytes();
    if left_bytes.len() != right_bytes.len() {
        return false;
    }
    left_bytes.ct_eq(right_bytes).into()
}

pub fn verify_bearer_token(auth_header: Option<&str>, expected_token_hash: &str) -> bool {
    let Some(header_value) = auth_header else {
        return false;
    };
    let Some(bearer_payload) = header_value.strip_prefix("Bearer ") else {
        return false;
    };
    let provided_token = bearer_payload.trim();
    if provided_token.is_empty() {
        return false;
    }
    let provided_hash = hash_token(provided_token);
    timing_safe_equal_str(&provided_hash, expected_token_hash)
}
