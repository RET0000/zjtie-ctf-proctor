use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub fn hash_token(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn timing_safe_equal_str(a: &str, b: &str) -> bool {
    let ba = a.as_bytes();
    let bb = b.as_bytes();
    if ba.len() != bb.len() {
        return false;
    }
    ba.ct_eq(bb).into()
}

pub fn verify_bearer_token(auth_header: Option<&str>, expected_token_hash: &str) -> bool {
    let Some(header) = auth_header else {
        return false;
    };
    let Some(rest) = header.strip_prefix("Bearer ") else {
        return false;
    };
    let provided = rest.trim();
    if provided.is_empty() {
        return false;
    }
    let provided_hash = hash_token(provided);
    timing_safe_equal_str(&provided_hash, expected_token_hash)
}
