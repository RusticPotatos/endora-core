//! The `ring` crypto adapter (ADR 0159, Slice 8b, section 2): the golden SAS and code vectors,
//! `ring` HMAC against RFC 2104 written over `sha2` on every join and accept proof the certified
//! 8a vectors carry, Ed25519 sign and verify, canonical base64url, and the key files (0600 in a
//! 0700 directory, never overwritten, refused when group-readable or a symlink).

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use endora_foundation::application::{PairingCode, PairingCrypto, PairingCryptoError};
use endora_foundation::domain::pairing::{
    Mac, Nonce, OfferId, PeerId, ProofVerdict, PublicKey, SigVerdict, Signature,
};
use endora_foundation::infrastructure::{RingPairingCrypto, base64url_decode, base64url_encode};
use serde_json::Value;
use sha2::{Digest, Sha256};

fn scratch(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("pair-crypto-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn adapter(name: &str) -> (RingPairingCrypto, PathBuf) {
    let keys = scratch(name).join("core.db.pairing-keys");
    (RingPairingCrypto::open(keys.clone()).unwrap(), keys)
}

fn key(text: &str) -> PublicKey {
    PublicKey::from_wire(text).unwrap()
}
fn nonce(text: &str) -> Nonce {
    Nonce::from_wire(text).unwrap()
}

// ------------------------------------------------------------------ golden vectors (section 2.4)

#[test]
fn the_sas_golden_vectors() {
    let (c, _) = adapter("sas");
    let vectors = [
        (
            "8N2TcWwAHMksvNx9247gflREGgr3v_9VDdpzOtHpm_A",
            "HjE0wQkCXh47flMEz0kFi1zSt_hsJ8eXaafcZbrPuXs",
            "KCQcEIY7utjjjwCuydEKWA",
            "hZfn93_sMvsFjjmYaLN7-w",
            "074276",
        ),
        (
            "BzefJ9PIpLe__-mA7hnywtS3GKN7N5-QuaM-mPNdVuI",
            "ML6Wx2iPjf4YUVvPGZnlOTZnMvDuU_XAyMNeMHas9l8",
            "r0-f4HTvpWugLvH0IBcKfg",
            "FcMCt_iyxJ-ZmpsB2uanpw",
            "182491",
        ),
    ];
    for (issuer, joiner, jn, inn, want) in vectors {
        let sas = c.sas(&key(issuer), &key(joiner), &nonce(jn), &nonce(inn));
        assert_eq!(sas.to_string(), want);
        // Swapping the two keys or the two nonces gives another SAS.
        assert_ne!(
            c.sas(&key(joiner), &key(issuer), &nonce(jn), &nonce(inn)),
            sas
        );
        assert_ne!(
            c.sas(&key(issuer), &key(joiner), &nonce(inn), &nonce(jn)),
            sas
        );
    }
}

#[test]
fn the_code_golden_vectors_and_canonical_parsing() {
    let (c, _) = adapter("code");
    let first: [u8; 16] = std::array::from_fn(|n| u8::try_from(n).unwrap());
    let code = PairingCode::from_bytes(first);
    assert_eq!(code.render(), "00-0410-6105-0R3G-G28A-1C60-T3GF");
    assert_eq!(
        format!("sha256:{}", c.code_digest(&code)),
        "sha256:be45cb2605bf36bebde684841a28f0fd43c69850a3dce5fedba69928ee3a8991"
    );
    let all = PairingCode::from_bytes([0xff; 16]);
    assert_eq!(all.render(), "7Z-ZZZZ-ZZZZ-ZZZZ-ZZZZ-ZZZZ-ZZZZ");
    assert_eq!(
        format!("sha256:{}", c.code_digest(&all)),
        "sha256:5ac6a5945f16500911219129984ba8b387a06f24fe383ce4e81a73294065461b"
    );
    let digest_of = |text: &str| PairingCode::parse(text).map(|p| c.code_digest(&p));
    let want = Some(c.code_digest(&code));
    for spelling in [
        "00-0410-6105-0R3G-G28A-1C60-T3GF",
        "00-0410-6105-0r3g-g28a-1c60-t3gf",
        "000410--61050R3GG28A1C60T3GF",
        "OO-O41O-61O5-OR3G-G28A-LC6O-T3GF",
        "00-04I0-6105-0R3G-G28A-1C60-T3GF",
    ] {
        assert_eq!(digest_of(spelling), want, "{spelling}");
    }
    for refused in [
        "80-0410-6105-0R3G-G28A-1C60-T3GF",
        "00-0410-6105-0R3G-G28A-1C60-T3GU",
        "00-0410-6105-0R3G-G28A-1C60-T3G",
        "00-0410-6105-0R3G-G28A-1C60-T3GF0",
        "00 0410 6105 0R3G G28A 1C60 T3GF",
        "",
    ] {
        assert!(PairingCode::parse(refused).is_none(), "{refused}");
    }
    // The code never prints itself.
    assert_eq!(format!("{code:?}"), "PairingCode(..)");
}

#[test]
fn fresh_offers_and_nonces_are_random_and_well_formed() {
    let (c, _) = adapter("fresh");
    let (o1, k1) = c.fresh_offer().unwrap();
    let (o2, k2) = c.fresh_offer().unwrap();
    assert_ne!(o1, o2);
    assert_ne!(c.code_digest(&k1), c.code_digest(&k2));
    assert_eq!(o1.as_str().len(), 22);
    assert!(PairingCode::parse(&k1.render()).is_some());
    let (n1, n2) = (c.fresh_nonce().unwrap(), c.fresh_nonce().unwrap());
    assert_ne!(n1, n2);
    assert_eq!(base64url_decode(n1.as_str()).unwrap().len(), 16);
}

// ------------------------------------------------------------------ base64url and fingerprints

#[test]
fn base64url_is_canonical_and_round_trips() {
    for n in 0..40usize {
        let bytes: Vec<u8> = (0..n)
            .map(|k| u8::try_from(k * 37 % 256).unwrap())
            .collect();
        let text = base64url_encode(&bytes);
        assert!(!text.contains('='));
        assert_eq!(base64url_decode(&text).unwrap(), bytes);
    }
    // 32 bytes leave two spare bits in the last symbol: only the zero-bit spelling decodes.
    let text = base64url_encode(&[7u8; 32]);
    let last = text.chars().last().unwrap();
    let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let pos = alphabet.find(last).unwrap();
    let spare = alphabet.chars().nth(pos + 1).unwrap();
    let respelled = format!("{}{spare}", &text[..text.len() - 1]);
    assert!(base64url_decode(&respelled).is_none(), "spare bits refused");
    assert!(base64url_decode("ab=c").is_none());
    assert!(base64url_decode("a").is_none());
    let (c, _) = adapter("fingerprint");
    assert!(c.fingerprint(&key(&text)).is_some());
    assert!(c.fingerprint(&key(&respelled)).is_none());
    let want: [u8; 16] = Sha256::digest([7u8; 32])[..16].try_into().unwrap();
    assert_eq!(c.fingerprint(&key(&text)), Some(PeerId(want)));
}

// ------------------------------------------------------------------ HMAC against RFC 2104

/// RFC 2104 HMAC over SHA-256, written out (as the 8a tests do).
fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    block[..key.len()].copy_from_slice(key);
    let mut inner = Sha256::new();
    inner.update(block.map(|b| b ^ 0x36));
    inner.update(message);
    let inner = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(block.map(|b| b ^ 0x5c));
    outer.update(inner);
    outer.finalize().into()
}

fn framed(label: &str, parts: &[&str]) -> Vec<u8> {
    let mut m = label.as_bytes().to_vec();
    for p in parts {
        m.push(0);
        m.extend_from_slice(p.as_bytes());
    }
    m
}

fn ungroup(v: Value) -> Value {
    match v {
        Value::String(s) => {
            let blocks: Vec<&str> = s.split('-').collect();
            let grouped = blocks.len() >= 2
                && blocks.iter().all(|b| {
                    b.len() == 16
                        && b.bytes()
                            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
                });
            Value::String(if grouped { s.replace('-', "") } else { s })
        }
        Value::Array(items) => Value::Array(items.into_iter().map(ungroup).collect()),
        Value::Object(m) => Value::Object(m.into_iter().map(|(k, v)| (k, ungroup(v))).collect()),
        other => other,
    }
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|k| u8::from_str_radix(&text[k..k + 2], 16).unwrap())
        .collect()
}

#[test]
fn ring_hmac_equals_rfc_2104_on_every_certified_join_and_accept_proof() {
    let (c, _) = adapter("hmac");
    let mut seen = (0, 0);
    for fixture in [
        include_str!("fixtures/pairing/wire_v1_grouped.json"),
        include_str!("fixtures/pairing/extension_v1_grouped.json"),
    ] {
        let doc = ungroup(serde_json::from_str(fixture).unwrap());
        for v in doc["vectors"].as_array().unwrap() {
            let (node, msg) = (&v["node"], &v["message"]);
            let Some(code_hex) = node["offer"]["code_hex"].as_str() else {
                continue;
            };
            let s = |x: &Value| x.as_str().unwrap().to_owned();
            let code_bytes: [u8; 16] = unhex(code_hex).try_into().unwrap();
            let code = PairingCode::from_bytes(code_bytes);
            let offer = s(&node["offer"]["offer_id"]);
            let issuer = s(&node["offer"]["issuer_pub"]);
            let (Some(offer_id), Some(issuer_key)) =
                (OfferId::from_wire(&offer), PublicKey::from_wire(&issuer))
            else {
                continue;
            };
            match msg["type"].as_str() {
                Some("join_request") => {
                    let (Some(jp), Some(jn), Some(proof)) = (
                        msg["joiner_pub"].as_str().and_then(PublicKey::from_wire),
                        msg["joiner_nonce"].as_str().and_then(Nonce::from_wire),
                        msg["proof"].as_str().and_then(Mac::from_hex),
                    ) else {
                        continue;
                    };
                    let rfc = hmac_sha256(
                        &code_bytes,
                        &framed(
                            "endora-join-v1",
                            &[&offer, &issuer, jp.as_str(), jn.as_str()],
                        ),
                    );
                    let ring = c.join_proof(&code, &offer_id, &issuer_key, &jp, &jn);
                    assert_eq!(ring.0, rfc, "{}", s(&v["id"]));
                    let verdict =
                        c.check_join_proof(&code, &offer_id, &issuer_key, &jp, &jn, &proof);
                    let want = if proof.0 == rfc {
                        ProofVerdict::Matches
                    } else {
                        ProofVerdict::DoesNotMatch
                    };
                    assert_eq!(verdict, want, "{}", s(&v["id"]));
                    seen.0 += 1;
                }
                Some("join_accept") => {
                    let (Some(own), Some(own_nonce), Some(inn), Some(proof)) = (
                        node["own_pub"].as_str().and_then(PublicKey::from_wire),
                        node["own_nonce"].as_str().and_then(Nonce::from_wire),
                        msg["issuer_nonce"].as_str().and_then(Nonce::from_wire),
                        msg["proof"].as_str().and_then(Mac::from_hex),
                    ) else {
                        continue;
                    };
                    let rfc = hmac_sha256(
                        &code_bytes,
                        &framed(
                            "endora-accept-v1",
                            &[
                                &offer,
                                &issuer,
                                own.as_str(),
                                own_nonce.as_str(),
                                inn.as_str(),
                            ],
                        ),
                    );
                    let ring =
                        c.accept_proof(&code, &offer_id, &issuer_key, &own, &own_nonce, &inn);
                    assert_eq!(ring.0, rfc, "{}", s(&v["id"]));
                    let verdict = c.check_accept_proof(
                        &code,
                        &offer_id,
                        &issuer_key,
                        &own,
                        &own_nonce,
                        &inn,
                        &proof,
                    );
                    let want = if proof.0 == rfc {
                        ProofVerdict::Matches
                    } else {
                        ProofVerdict::DoesNotMatch
                    };
                    assert_eq!(verdict, want, "{}", s(&v["id"]));
                    seen.1 += 1;
                }
                _ => {}
            }
        }
    }
    assert!(seen.0 >= 10 && seen.1 >= 3, "proofs checked: {seen:?}");
}

// ------------------------------------------------------------------ Ed25519 and key files

#[test]
fn ed25519_signs_and_verifies_and_refuses_a_flipped_bit_or_another_key() {
    let (c, keys) = adapter("ed25519");
    let me = c.generate_identity().unwrap();
    let other = c.generate_identity().unwrap();
    assert_ne!(me.peer_id, other.peer_id);
    assert_eq!(c.fingerprint(&me.public), Some(me.peer_id));
    let message = b"canonical bytes of a message";
    let sig = c.sign(&me.peer_id, message).unwrap();
    assert_eq!(sig.as_str().len(), 86);
    assert_eq!(c.verify(&me.public, message, &sig), SigVerdict::Valid);
    assert_eq!(c.verify(&other.public, message, &sig), SigVerdict::Invalid);
    assert_eq!(
        c.verify(&me.public, b"canonical bytes of a messagE", &sig),
        SigVerdict::Invalid
    );
    let mut raw = base64url_decode(sig.as_str()).unwrap();
    raw[10] ^= 1;
    let flipped = Signature::from_wire(&base64url_encode(&raw)).unwrap();
    assert_eq!(c.verify(&me.public, message, &flipped), SigVerdict::Invalid);
    // A non-canonical key or signature spelling is invalid, never an error.
    let text = sig.as_str().to_owned();
    let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let last = alphabet.find(text.chars().last().unwrap()).unwrap();
    let bent = format!(
        "{}{}",
        &text[..85],
        alphabet.chars().nth((last + 1) % 64).unwrap()
    );
    assert_eq!(
        c.verify(&me.public, message, &Signature::from_wire(&bent).unwrap()),
        SigVerdict::Invalid
    );
    assert!(c.has_key(&me.peer_id));
    let unknown = PeerId([9; 16]);
    assert!(!c.has_key(&unknown));
    assert_eq!(
        c.sign(&unknown, message),
        Err(PairingCryptoError::KeyMissing)
    );
    // Files: 0600 in a 0700 directory, named by the peer id.
    let dir_mode = std::fs::metadata(&keys).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700);
    let file = keys.join(format!("{}.pk8", me.peer_id));
    let file_mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
    assert_eq!(file_mode, 0o600);
    // Forget removes it; forgetting again is fine.
    c.forget(&me.peer_id).unwrap();
    assert!(!file.exists());
    assert!(!c.has_key(&me.peer_id));
    c.forget(&me.peer_id).unwrap();
}

#[test]
fn a_group_readable_or_symlinked_key_file_is_refused() {
    let (c, keys) = adapter("modes");
    let me = c.generate_identity().unwrap();
    let file = keys.join(format!("{}.pk8", me.peer_id));
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();
    assert!(!c.has_key(&me.peer_id));
    assert_eq!(c.sign(&me.peer_id, b"m"), Err(PairingCryptoError::KeyFile));
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(c.sign(&me.peer_id, b"m").is_ok());
    // A symlink in the key's place is never followed.
    let real = keys.join("real.pk8");
    std::fs::rename(&file, &real).unwrap();
    std::os::unix::fs::symlink(&real, &file).unwrap();
    assert!(!c.has_key(&me.peer_id));
    assert_eq!(c.sign(&me.peer_id, b"m"), Err(PairingCryptoError::KeyFile));
    // A file that is not a key document is a format error, not a panic.
    std::fs::remove_file(&file).unwrap();
    std::fs::write(&file, b"not a key").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        c.sign(&me.peer_id, b"m"),
        Err(PairingCryptoError::KeyFormat)
    );
}

#[test]
fn the_key_directory_must_be_private_and_not_a_symlink() {
    let base = scratch("dirs");
    let open = base.join("open.pairing-keys");
    std::fs::create_dir(&open).unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o750)).unwrap();
    assert_eq!(
        RingPairingCrypto::open(open.clone()).err(),
        Some(PairingCryptoError::KeyDir)
    );
    assert_eq!(
        RingPairingCrypto::open_read_only(open).err(),
        Some(PairingCryptoError::KeyDir)
    );
    let real = base.join("real");
    std::fs::create_dir(&real).unwrap();
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
    let link = base.join("link.pairing-keys");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert_eq!(
        RingPairingCrypto::open(link).err(),
        Some(PairingCryptoError::KeyDir)
    );
    // Read-only never creates the directory, and a missing one simply has no keys.
    let missing = base.join("missing.pairing-keys");
    let ro = RingPairingCrypto::open_read_only(missing.clone()).unwrap();
    assert!(!missing.exists());
    assert!(!ro.has_key(&PeerId([1; 16])));
    assert!(ro.generate_identity().is_err());
    assert!(!missing.exists());
    // The writable adapter creates it 0700.
    RingPairingCrypto::open(missing.clone()).unwrap();
    assert_eq!(
        std::fs::metadata(&missing).unwrap().permissions().mode() & 0o777,
        0o700
    );
}

#[test]
fn errors_carry_no_input() {
    for e in [
        PairingCryptoError::Random,
        PairingCryptoError::KeyDir,
        PairingCryptoError::KeyFile,
        PairingCryptoError::KeyFormat,
        PairingCryptoError::KeyMissing,
    ] {
        let text = e.to_string();
        assert!(!text.is_empty() && !text.contains('/'), "{text}");
    }
}
