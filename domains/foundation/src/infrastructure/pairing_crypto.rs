//! The pairing crypto adapter (ADR 0159, Slice 8b): Ed25519 identities and signatures and
//! HMAC-SHA256 proofs through `ring`, the SAS and code digest through `sha2`, canonical
//! base64url written by hand, and the private key files.
//!
//! This is the only file in the crate that names `ring` (a boundary test holds it). Keys live
//! only in `KEYDIR/PEER_ID.pk8` (PKCS#8 v2, mode 0600, in a 0700 directory that is not a symlink,
//! created once and never overwritten, read without following a link). No key byte leaves this
//! file: [`NewIdentity`] holds public values, errors carry no input, and nothing here derives
//! `Debug` over secret bytes.

use std::path::PathBuf;

use ring::{hmac, rand, signature};
use sha2::{Digest, Sha256};

use super::os_random;
use crate::application::{NewIdentity, PairingCode, PairingCrypto, PairingCryptoError, Sas};
use crate::domain::pairing::{
    Mac, Nonce, OfferId, PeerId, ProofVerdict, PublicKey, SigVerdict, Signature,
};

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
/// The most bytes a key file may hold (an Ed25519 PKCS#8 v2 document is 83).
const MAX_KEY_FILE: usize = 256;

/// RFC 4648 section 5 base64url, no padding.
#[must_use]
pub fn base64url_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for k in 0..=chunk.len() {
            out.push(char::from(ALPHABET[((n >> (18 - 6 * k)) & 63) as usize]));
        }
    }
    out
}

/// Canonical base64url decoding: no padding, the alphabet only, and the spare low bits of the
/// last symbol zero, so each value has exactly one accepted spelling. `None` for anything else.
#[must_use]
pub fn base64url_decode(text: &str) -> Option<Vec<u8>> {
    if text.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in text.bytes() {
        let v = ALPHABET.iter().position(|a| *a == c)?;
        acc = (acc << 6) | u32::try_from(v).ok()?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xff).ok()?);
            acc &= (1 << bits) - 1;
        }
    }
    (acc == 0).then_some(out)
}

/// The raw bytes of a key in its one canonical spelling, of exactly `len` bytes.
fn raw_exact(text: &str, len: usize) -> Option<Vec<u8>> {
    base64url_decode(text).filter(|b| b.len() == len)
}

fn framed(label: &str, parts: &[&str]) -> Vec<u8> {
    let mut m = label.as_bytes().to_vec();
    for p in parts {
        m.push(0);
        m.extend_from_slice(p.as_bytes());
    }
    m
}

fn mac_of(code: &PairingCode, message: &[u8]) -> Mac {
    let key = hmac::Key::new(hmac::HMAC_SHA256, code.bytes());
    let tag = hmac::sign(&key, message);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    Mac(out)
}

fn check_mac(code: &PairingCode, message: &[u8], got: &Mac) -> ProofVerdict {
    let key = hmac::Key::new(hmac::HMAC_SHA256, code.bytes());
    match hmac::verify(&key, message, &got.0) {
        Ok(()) => ProofVerdict::Matches,
        Err(_) => ProofVerdict::DoesNotMatch,
    }
}

fn random16() -> Result<[u8; 16], PairingCryptoError> {
    let bytes = os_random(16).map_err(|_| PairingCryptoError::Random)?;
    bytes.try_into().map_err(|_| PairingCryptoError::Random)
}

/// The `ring` adapter over one key directory (`DB.pairing-keys`).
pub struct RingPairingCrypto {
    key_dir: PathBuf,
    writable: bool,
}

impl RingPairingCrypto {
    /// The adapter over `key_dir`. Creates the directory with mode 0700 when missing; refuses a
    /// directory that is a symlink or has any group or other mode bit.
    ///
    /// # Errors
    /// [`PairingCryptoError::KeyDir`].
    pub fn open(key_dir: PathBuf) -> Result<Self, PairingCryptoError> {
        files::ensure_dir(&key_dir)?;
        Ok(Self {
            key_dir,
            writable: true,
        })
    }

    /// A read-only view for `pair list`: never creates `key_dir`. When it is missing there are
    /// no keys (`has_key` is false, signing is `KeyMissing`, a new identity is `KeyDir`); when
    /// present, the same symlink and mode checks apply.
    ///
    /// # Errors
    /// [`PairingCryptoError::KeyDir`].
    pub fn open_read_only(key_dir: PathBuf) -> Result<Self, PairingCryptoError> {
        files::check_dir_if_present(&key_dir)?;
        Ok(Self {
            key_dir,
            writable: false,
        })
    }

    fn key_path(&self, peer: &PeerId) -> PathBuf {
        self.key_dir.join(format!("{peer}.pk8"))
    }
}

impl PairingCrypto for RingPairingCrypto {
    fn generate_identity(&self) -> Result<NewIdentity, PairingCryptoError> {
        if !self.writable {
            return Err(PairingCryptoError::KeyDir);
        }
        let document = signature::Ed25519KeyPair::generate_pkcs8(&rand::SystemRandom::new())
            .map_err(|_| PairingCryptoError::Random)?;
        let pair = signature::Ed25519KeyPair::from_pkcs8(document.as_ref())
            .map_err(|_| PairingCryptoError::KeyFormat)?;
        let raw = signature::KeyPair::public_key(&pair).as_ref().to_vec();
        let public =
            PublicKey::from_wire(&base64url_encode(&raw)).ok_or(PairingCryptoError::KeyFormat)?;
        let peer_id = PeerId(fingerprint_raw(&raw));
        files::write_new(&self.key_dir, &self.key_path(&peer_id), document.as_ref())?;
        Ok(NewIdentity { peer_id, public })
    }

    fn fingerprint(&self, key: &PublicKey) -> Option<PeerId> {
        raw_exact(key.as_str(), 32).map(|raw| PeerId(fingerprint_raw(&raw)))
    }

    fn fresh_offer(&self) -> Result<(OfferId, PairingCode), PairingCryptoError> {
        let id = OfferId::from_wire(&base64url_encode(&random16()?))
            .ok_or(PairingCryptoError::Random)?;
        Ok((id, PairingCode::from_bytes(random16()?)))
    }

    fn fresh_nonce(&self) -> Result<Nonce, PairingCryptoError> {
        Nonce::from_wire(&base64url_encode(&random16()?)).ok_or(PairingCryptoError::Random)
    }

    fn code_digest(&self, code: &PairingCode) -> String {
        super::sha256_hex(code.bytes())
    }

    fn join_proof(
        &self,
        code: &PairingCode,
        offer: &OfferId,
        issuer: &PublicKey,
        joiner: &PublicKey,
        joiner_nonce: &Nonce,
    ) -> Mac {
        mac_of(code, &join_message(offer, issuer, joiner, joiner_nonce))
    }

    fn accept_proof(
        &self,
        code: &PairingCode,
        offer: &OfferId,
        issuer: &PublicKey,
        joiner: &PublicKey,
        joiner_nonce: &Nonce,
        issuer_nonce: &Nonce,
    ) -> Mac {
        mac_of(
            code,
            &accept_message(offer, issuer, joiner, joiner_nonce, issuer_nonce),
        )
    }

    fn check_join_proof(
        &self,
        code: &PairingCode,
        offer: &OfferId,
        issuer: &PublicKey,
        joiner: &PublicKey,
        joiner_nonce: &Nonce,
        got: &Mac,
    ) -> ProofVerdict {
        check_mac(
            code,
            &join_message(offer, issuer, joiner, joiner_nonce),
            got,
        )
    }

    fn check_accept_proof(
        &self,
        code: &PairingCode,
        offer: &OfferId,
        issuer: &PublicKey,
        joiner: &PublicKey,
        joiner_nonce: &Nonce,
        issuer_nonce: &Nonce,
        got: &Mac,
    ) -> ProofVerdict {
        check_mac(
            code,
            &accept_message(offer, issuer, joiner, joiner_nonce, issuer_nonce),
            got,
        )
    }

    fn sas(
        &self,
        issuer: &PublicKey,
        joiner: &PublicKey,
        joiner_nonce: &Nonce,
        issuer_nonce: &Nonce,
    ) -> Sas {
        let digest = Sha256::digest(framed(
            "endora-sas-v1",
            &[
                issuer.as_str(),
                joiner.as_str(),
                joiner_nonce.as_str(),
                issuer_nonce.as_str(),
            ],
        ));
        let mut first = [0u8; 8];
        first.copy_from_slice(&digest[..8]);
        let value = u64::from_be_bytes(first) % 1_000_000;
        Sas::new(u32::try_from(value).unwrap_or(0))
    }

    fn sign(&self, signer: &PeerId, message: &[u8]) -> Result<Signature, PairingCryptoError> {
        let mut buf = [0u8; MAX_KEY_FILE];
        let read = files::read_key(&self.key_path(signer), &mut buf);
        let result = read.and_then(|n| {
            let pair = signature::Ed25519KeyPair::from_pkcs8(&buf[..n])
                .map_err(|_| PairingCryptoError::KeyFormat)?;
            let sig = pair.sign(message);
            Signature::from_wire(&base64url_encode(sig.as_ref()))
                .ok_or(PairingCryptoError::KeyFormat)
        });
        buf.fill(0);
        std::hint::black_box(&buf);
        result
    }

    fn verify(&self, key: &PublicKey, message: &[u8], sig: &Signature) -> SigVerdict {
        let (Some(raw), Some(sig)) = (raw_exact(key.as_str(), 32), raw_exact(sig.as_str(), 64))
        else {
            return SigVerdict::Invalid;
        };
        match signature::UnparsedPublicKey::new(&signature::ED25519, raw).verify(message, &sig) {
            Ok(()) => SigVerdict::Valid,
            Err(_) => SigVerdict::Invalid,
        }
    }

    fn has_key(&self, signer: &PeerId) -> bool {
        files::is_private_file(&self.key_path(signer))
    }

    fn forget(&self, signer: &PeerId) -> Result<(), PairingCryptoError> {
        match std::fs::remove_file(self.key_path(signer)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(PairingCryptoError::KeyFile),
        }
    }
}

fn fingerprint_raw(raw: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out.copy_from_slice(&Sha256::digest(raw)[..16]);
    out
}

fn join_message(offer: &OfferId, issuer: &PublicKey, joiner: &PublicKey, nonce: &Nonce) -> Vec<u8> {
    framed(
        "endora-join-v1",
        &[
            offer.as_str(),
            issuer.as_str(),
            joiner.as_str(),
            nonce.as_str(),
        ],
    )
}

fn accept_message(
    offer: &OfferId,
    issuer: &PublicKey,
    joiner: &PublicKey,
    joiner_nonce: &Nonce,
    issuer_nonce: &Nonce,
) -> Vec<u8> {
    framed(
        "endora-accept-v1",
        &[
            offer.as_str(),
            issuer.as_str(),
            joiner.as_str(),
            joiner_nonce.as_str(),
            issuer_nonce.as_str(),
        ],
    )
}

/// The key directory and key files, with explicit modes (the umask cannot widen them).
#[cfg(unix)]
mod files {
    use std::fs::{DirBuilder, File, OpenOptions};
    use std::io::{Read, Write};
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
    use std::path::Path;

    use crate::application::PairingCryptoError;

    const PRIVATE_BITS: u32 = 0o077;

    fn check_dir(dir: &Path) -> Result<(), PairingCryptoError> {
        let meta = std::fs::symlink_metadata(dir).map_err(|_| PairingCryptoError::KeyDir)?;
        if !meta.is_dir() || meta.mode() & PRIVATE_BITS != 0 {
            return Err(PairingCryptoError::KeyDir);
        }
        Ok(())
    }

    pub(super) fn ensure_dir(dir: &Path) -> Result<(), PairingCryptoError> {
        match DirBuilder::new().mode(0o700).create(dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(PairingCryptoError::KeyDir),
        }
        check_dir(dir)
    }

    pub(super) fn check_dir_if_present(dir: &Path) -> Result<(), PairingCryptoError> {
        match std::fs::symlink_metadata(dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(PairingCryptoError::KeyDir),
            Ok(_) => check_dir(dir),
        }
    }

    pub(super) fn write_new(
        dir: &Path,
        path: &Path,
        bytes: &[u8],
    ) -> Result<(), PairingCryptoError> {
        check_dir(dir)?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|_| PairingCryptoError::KeyFile)?;
        let written = file
            .write_all(bytes)
            .and_then(|()| file.sync_all())
            .and_then(|()| File::open(dir)?.sync_all());
        if written.is_err() {
            let _ = std::fs::remove_file(path);
            return Err(PairingCryptoError::KeyFile);
        }
        Ok(())
    }

    pub(super) fn is_private_file(path: &Path) -> bool {
        std::fs::symlink_metadata(path)
            .is_ok_and(|m| m.file_type().is_file() && m.mode() & PRIVATE_BITS == 0)
    }

    /// Reads the key file into `buf` without following a link; returns the length.
    pub(super) fn read_key(path: &Path, buf: &mut [u8]) -> Result<usize, PairingCryptoError> {
        use rustix::fs::{Mode, OFlags, open};
        let fd = match open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => return Err(PairingCryptoError::KeyMissing),
            Err(_) => return Err(PairingCryptoError::KeyFile),
        };
        let mut file = File::from(fd);
        let meta = file.metadata().map_err(|_| PairingCryptoError::KeyFile)?;
        if !meta.file_type().is_file() || meta.mode() & PRIVATE_BITS != 0 {
            return Err(PairingCryptoError::KeyFile);
        }
        let mut n = 0;
        loop {
            if n == buf.len() {
                return Err(PairingCryptoError::KeyFormat);
            }
            match file.read(&mut buf[n..]) {
                Ok(0) => return Ok(n),
                Ok(k) => n += k,
                Err(_) => return Err(PairingCryptoError::KeyFile),
            }
        }
    }
}

/// Pairing keys need Unix file modes; elsewhere every key operation is refused.
#[cfg(not(unix))]
mod files {
    use std::path::Path;

    use crate::application::PairingCryptoError;

    pub(super) fn ensure_dir(_dir: &Path) -> Result<(), PairingCryptoError> {
        Err(PairingCryptoError::KeyDir)
    }

    pub(super) fn check_dir_if_present(_dir: &Path) -> Result<(), PairingCryptoError> {
        Err(PairingCryptoError::KeyDir)
    }

    pub(super) fn write_new(_: &Path, _: &Path, _: &[u8]) -> Result<(), PairingCryptoError> {
        Err(PairingCryptoError::KeyDir)
    }

    pub(super) fn is_private_file(_path: &Path) -> bool {
        false
    }

    pub(super) fn read_key(_: &Path, _: &mut [u8]) -> Result<usize, PairingCryptoError> {
        Err(PairingCryptoError::KeyFile)
    }
}
