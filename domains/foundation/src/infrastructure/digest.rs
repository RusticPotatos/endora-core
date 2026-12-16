//! One small digest helper for callers outside this crate (work #235): the lowercase hexadecimal
//! SHA-256 of some bytes, over the `sha2` and `hex` this crate already has, so a capability that
//! must check a hash needs no dependency of its own.

use sha2::{Digest, Sha256};

use super::hex;

/// The lowercase hexadecimal SHA-256 of `bytes` (64 characters).
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::sha256_hex;

    #[test]
    fn the_empty_input_and_a_short_one_have_their_known_digests() {
        assert_eq!(
            sha256_hex(b""),
            concat!(
                "e3b0c44298fc1c14",
                "9afbf4c8996fb924",
                "27ae41e4649b934c",
                "a495991b7852b855"
            )
        );
        assert_eq!(
            sha256_hex(b"abc"),
            concat!(
                "ba7816bf8f01cfea",
                "414140de5dae2223",
                "b00361a396177a9c",
                "b410ff61f20015ad"
            )
        );
    }

    #[test]
    fn the_digest_is_always_sixty_four_lowercase_hex_characters() {
        let d = sha256_hex(&[0xff; 1000]);
        assert_eq!(d.len(), 64);
        assert!(d.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    }
}
