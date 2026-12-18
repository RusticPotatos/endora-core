//! Owner requests (work #267), infrastructure: randomness. The kernel's random device, read with
//! a plain `std::fs::File` (no new crate, no `unsafe`). This is the only module that opens it.

use std::io::Read as _;

use crate::owner_submit::{Entropy, NoEntropy};

/// The kernel's random device.
const DEVICE: &str = "/dev/urandom";

/// [`Entropy`] from the kernel's random device.
#[derive(Debug, Clone, Copy, Default)]
pub struct Urandom;

impl Entropy for Urandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), NoEntropy> {
        let mut f = std::fs::File::open(DEVICE).map_err(|_| NoEntropy)?;
        f.read_exact(buf).map_err(|_| NoEntropy)
    }
}

/// A fresh 32-byte key for the preview tokens (process start; memory only).
///
/// # Errors
/// When no randomness can be had: the Desk must not start the owner route without it.
pub fn fresh_key(e: &dyn Entropy) -> Result<[u8; 32], String> {
    let mut key = [0u8; 32];
    e.fill(&mut key)
        .map_err(|_| "owner requests: no randomness for the preview key".to_owned())?;
    Ok(key)
}
