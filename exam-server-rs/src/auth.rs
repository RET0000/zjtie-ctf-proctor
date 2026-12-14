use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub fn hash_token(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hex::encode(hasher.finalize())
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
