//! Searching memory for values without knowing them.
//!
//! The host service sends fingerprints, so that the search leaves nothing behind to find:
//! `prefix` is the needle's first 8 bytes, salted and mixed, `hash` the first 16 bytes of
//! SHA-256 over salt and needle. `host/airlock_host/watch.py` computes the same two.

use std::collections::{HashMap, HashSet};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use sha2::{Digest, Sha256};

pub const LONGEST: usize = 256;
const SHORTEST: usize = 8;
const FILTER_BITS: usize = 1 << 20;

#[derive(Deserialize, Clone, Debug, PartialEq, Eq, Hash)]
pub struct Print {
    pub len: usize,
    pub prefix: String,
    pub hash: String,
}

/// splitmix64's finaliser: a bijection on 64 bits.
fn mix(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// Written so that the compiler makes wide instructions of it.
fn is_zero(page: &[u8]) -> bool {
    page.chunks(512)
        .all(|part| part.iter().fold(0, |all, b| all | b) == 0)
}

pub struct Watch {
    salt: Vec<u8>,
    salted: u64,
    filter: Vec<u64>,
    by_prefix: HashMap<u64, Vec<(usize, [u8; 16])>>,
}

impl Watch {
    pub fn new(salt: &[u8], prints: &[Print]) -> Result<Self> {
        ensure!(salt.len() >= 8, "the salt is too short");
        let mut filter = vec![0_u64; FILTER_BITS / 64];
        let mut by_prefix: HashMap<u64, Vec<(usize, [u8; 16])>> = HashMap::new();
        for print in prints.iter().collect::<HashSet<_>>() {
            ensure!(
                (SHORTEST..=LONGEST).contains(&print.len),
                "a fingerprint of {} bytes",
                print.len
            );
            let prefix = u64::from_str_radix(&print.prefix, 16).context("a prefix is not hex")?;
            let mut hash = [0_u8; 16];
            hex::decode_to_slice(&print.hash, &mut hash).context("a hash is not hex")?;
            let bit = prefix as usize % FILTER_BITS;
            filter[bit / 64] |= 1 << (bit % 64);
            by_prefix.entry(prefix).or_default().push((print.len, hash));
        }
        let mut first = [0_u8; 8];
        first.copy_from_slice(&salt[..8]);
        Ok(Self {
            salt: salt.to_vec(),
            salted: u64::from_le_bytes(first),
            filter,
            by_prefix,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.by_prefix.is_empty()
    }

    /// The needle that starts at `at`, by its length.
    pub fn at(&self, hay: &[u8], at: usize) -> Option<usize> {
        let word = hay.get(at..at + 8)?;
        let mut eight = [0_u8; 8];
        eight.copy_from_slice(word);
        let word = u64::from_le_bytes(eight);
        if word == 0 {
            return None;
        }
        let prefix = mix(word ^ self.salted);
        let bit = prefix as usize % FILTER_BITS;
        if self.filter[bit / 64] & (1 << (bit % 64)) == 0 {
            return None;
        }
        self.by_prefix.get(&prefix)?.iter().find_map(|(len, hash)| {
            let whole = hay.get(at..at + len)?;
            let found = Sha256::new()
                .chain_update(&self.salt)
                .chain_update(whole)
                .finalize();
            (found[..16] == hash[..]).then_some(*len)
        })
    }

    /// Every needle that starts in the first `starts` bytes of `hay`, as (where, length).
    pub fn find(&self, hay: &[u8], starts: usize) -> Vec<(usize, usize)> {
        let mut found = Vec::new();
        let mut at = 0;
        let end = starts.min(hay.len().saturating_sub(SHORTEST - 1));
        while at < end {
            // Most of a machine's memory was never written: whole zero pages are passed over.
            if at % 4096 == 0 && at + 4096 <= end && is_zero(&hay[at..at + 4096]) {
                at += 4096;
                continue;
            }
            if let Some(len) = self.at(hay, at) {
                found.push((at, len));
            }
            at += 1;
        }
        found
    }
}

#[cfg(test)]
pub fn print_of(needle: &[u8], salt: &[u8]) -> Print {
    let first = |b: &[u8]| u64::from_le_bytes(b[..8].try_into().unwrap());
    Print {
        len: needle.len(),
        prefix: format!("{:016x}", mix(first(needle) ^ first(salt))),
        hash: hex::encode(
            &Sha256::new()
                .chain_update(salt)
                .chain_update(needle)
                .finalize()[..16],
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SALT: &[u8] = b"0123456789abcdef";

    #[test]
    fn finds_every_copy_and_nothing_else() {
        let watch = Watch::new(
            SALT,
            &[
                print_of(b"046 454 286", SALT),
                print_of(b"jane@example.com", SALT),
            ],
        )
        .unwrap();
        let mut hay = vec![0_u8; 20_000];
        hay[4095..4106].copy_from_slice(b"046 454 286");
        hay[9000..9016].copy_from_slice(b"jane@example.com");
        hay[12_000..12_016].copy_from_slice(b"jane@example.org");
        assert_eq!(watch.find(&hay, hay.len()), [(4095, 11), (9000, 16)]);
        assert_eq!(watch.find(&hay, 5000), [(4095, 11)]);
    }

    #[test]
    fn agrees_with_the_host_service() {
        // From host/tests/test_watch.py: the same needle and salt, printed by Python.
        let print = print_of(b"046 454 286", SALT);
        assert_eq!(print.prefix, "4624d7fdc9d02734");
        assert_eq!(print.hash, "30c1f27d6ecf3a5a1b75c8323fcc5553");
    }

    #[test]
    fn a_value_at_the_very_end_is_found_and_a_cut_one_is_not() {
        let watch = Watch::new(SALT, &[print_of(b"046 454 286", SALT)]).unwrap();
        assert_eq!(watch.find(b"xx046 454 286", 13), [(2, 11)]);
        assert!(watch.find(b"xx046 454 28", 12).is_empty());
    }
}
