//!
//! The law: a signature of the house is ML-DSA-87 (FIPS 204, its highest parameter set, category 5), alone. No elliptic curve, no hybrid sibling.
//!
//! Three things, and nothing else:
//!   1. a key: made fresh, or from its 32-byte seed; named by the sha256 of its public key, so an entry names its key in 32 bytes, not 2,592;
//!   2. a signature under a DOMAIN: what is signed is `message(domain, body)`, so a signature made for one purpose never verifies for another. The
//!      domain rides in the message, not in FIPS 204's context string, because every stack of the house signs a plain message (this crate, OpenSSL in
//!      Node, Apple's CryptoKit, Android's Keystore) and not every one exposes the context;
//!   3. THE SEAL: one signature of a seat over the hashes of its own entries since its last seal. Measured on the live Nest on Nov 20 2026: 173,000
//!      signed entries a day by 6 keys; a 4,627-byte signature on each is 1.07 GB a day, a seal every 30 s from the busiest seat 18 MB. The entries
//!      that carry authority (a grant, a command, a release, the cutover) are signed each, by `sign`.
//!
//! Lane 1 wired it to nothing. Lane 2 (`nest`, Nov 20 2026): the shapes the Nest takes (an entry signed each, an entry to be sealed, the seal)

pub mod yeslaw;

pub use yeslaw::{hex, key_name, unhex, Hash, FRAME, PUBLIC_KEY_LEN};

use aws_lc_rs::digest::{digest, SHA256};
use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_87, ML_DSA_87_SIGNING};

/// The house's signature, in the words every line says.
pub const THE_NAME: &str = "ML-DSA-87";
/// FIPS 204's sizes for it, in bytes.
pub const SIGNATURE_LEN: usize = 4627;
pub const SEED_LEN: usize = 32;
/// The domain a seal is signed under.
pub const SEAL_DOMAIN: &str = "harmony:seal";
/// The most hashes one seal covers: a seat seals long before this; the bound keeps a verifier's work bounded.
pub const SEAL_MOST: usize = 65_536;


/// Why the law refused, in words a log line can say once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    /// the library could not make or load the key
    Key,
    /// the library could not sign
    Sign,
    /// a domain longer than 65,535 bytes, or empty
    Domain,
    /// a seal over nothing, or over more than `SEAL_MOST` hashes
    SealCount,
    /// the seal names another key than the one it is checked against
    SealKey,
    /// the seal's count or root is not that of the hashes given
    SealRoot,
    /// the signature does not verify
    Signature,
    /// an entry's body is not one this crate writes (not an object, or a fraction, a huge number or a key that is not ASCII in it)
    Body,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Refused::Key => "the key could not be made or loaded",
            Refused::Sign => "the signature could not be made",
            Refused::Domain => "the domain is empty or too long",
            Refused::SealCount => "a seal covers between 1 and 65,536 entries",
            Refused::SealKey => "the seal names another key",
            Refused::SealRoot => "the seal does not cover these entries in this order",
            Refused::Signature => "the signature does not verify",
            Refused::Body => "the entry's body is not one this crate signs",
        })
    }
}

impl std::error::Error for Refused {}

pub(crate) fn sha256(parts: &[&[u8]]) -> Hash {
    let mut all = Vec::with_capacity(parts.iter().map(|p| p.len()).sum());
    for p in parts {
        all.extend_from_slice(p);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(digest(&SHA256, &all).as_ref());
    out
}

/// What is signed: the frame, the domain's length (two bytes, big end first), the domain, the body.
pub fn message(domain: &str, body: &[u8]) -> Result<Vec<u8>, Refused> {
    yeslaw::frame(domain, body).ok_or(Refused::Domain)
}

/// Does `signature` verify for `body` under `domain` by `public_key`? Anything that is not an ML-DSA-87 key and signature of the right sizes is false.
pub fn verify(public_key: &[u8], domain: &str, body: &[u8], signature: &[u8]) -> bool {
    if public_key.len() != PUBLIC_KEY_LEN || signature.len() != SIGNATURE_LEN {
        return false;
    }
    match message(domain, body) {
        Ok(m) => UnparsedPublicKey::new(&ML_DSA_87, public_key).verify(&m, signature).is_ok(),
        Err(_) => false,
    }
}

/// A yes's signature over `body`: in the law's dialect, or (THE YES LAW READS THE OLD NAMES, yeslaw.rs) in the one of before the rename, its frame and
/// its domain both. Read only: nothing new is signed in the old dialect but an old ask's own answer.
pub fn verify_yes(public_key: &[u8], body: &[u8], signature: &[u8]) -> bool {
    verify(public_key, yeslaw::YES_DOMAIN, body, signature)
        || (public_key.len() == PUBLIC_KEY_LEN
            && signature.len() == SIGNATURE_LEN
            && yeslaw::old_frame(yeslaw::OLD_YES_DOMAIN, body).is_some_and(|m| UnparsedPublicKey::new(&ML_DSA_87, public_key).verify(&m, signature).is_ok()))
}

/// A Nest entry's ML-DSA-87 signature over `body`: accepts both current `harmony:nest` and pre-cutover `embertide:nest` frames.
pub fn verify_nest_body(public_key: &[u8], body: &[u8], signature: &[u8]) -> bool {
    verify(public_key, "harmony:nest", body, signature)
        || (public_key.len() == PUBLIC_KEY_LEN
            && signature.len() == SIGNATURE_LEN
            && yeslaw::old_frame("embertide:nest", body).is_some_and(|m| UnparsedPublicKey::new(&ML_DSA_87, public_key).verify(&m, signature).is_ok()))
}

/// A key that signs. Its seed leaves this crate one way only: into a seat's key file, by `nest::write_key`.
pub struct Signer {
    pair: PqdsaKeyPair,
    public: Vec<u8>,
    seed: [u8; SEED_LEN],
}

impl Signer {
    /// A fresh key: a seed from the system's randomness.
    pub fn generate() -> Result<Self, Refused> {
        let mut seed = [0u8; SEED_LEN];
        aws_lc_rs::rand::fill(&mut seed).map_err(|_| Refused::Key)?;
        Self::from_seed(&seed)
    }

    /// The key of a 32-byte seed: the same seed is the same key on every stack (FIPS 204's key generation).
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Result<Self, Refused> {
        let pair = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, seed).map_err(|_| Refused::Key)?;
        let public = pair.public_key().as_ref().to_vec();
        if public.len() != PUBLIC_KEY_LEN {
            return Err(Refused::Key);
        }
        Ok(Signer { pair, public, seed: *seed })
    }

    pub(crate) fn seed(&self) -> &[u8; SEED_LEN] {
        &self.seed
    }

    /// The public key's 2,592 bytes.
    pub fn public_key(&self) -> &[u8] {
        &self.public
    }

    /// The key's name.
    pub fn key_name(&self) -> Hash {
        key_name(&self.public)
    }

    /// Sign `body` under `domain`: 4,627 bytes.
    pub fn sign(&self, domain: &str, body: &[u8]) -> Result<Vec<u8>, Refused> {
        self.sign_message(&message(domain, body)?)
    }

    pub fn sign_message(&self, m: &[u8]) -> Result<Vec<u8>, Refused> {
        let mut sig = vec![0u8; SIGNATURE_LEN];
        let n = self.pair.sign(m, &mut sig).map_err(|_| Refused::Sign)?;
        if n != SIGNATURE_LEN {
            return Err(Refused::Sign);
        }
        Ok(sig)
    }

    /// Seal these entry hashes, in their order, after the seal `prev` (None for a key's first seal).
    pub fn seal(&self, prev: Option<Hash>, hashes: &[Hash]) -> Result<Seal, Refused> {
        let (count, root) = seal_root(hashes)?;
        let key = self.key_name();
        let signature = self.sign(SEAL_DOMAIN, &seal_body(&key, prev.as_ref(), count, &root))?;
        Ok(Seal { key, prev, count, root, signature })
    }
}

/// One signature of a seat over a run of its entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seal {
    /// the name of the key that sealed
    pub key: Hash,
    /// the hash of that key's seal before this one (`Seal::hash`), None for its first: a seal that went missing is seen at the next
    pub prev: Option<Hash>,
    /// how many entries it covers
    pub count: u32,
    /// the root over their hashes, in order
    pub root: Hash,
    /// the ML-DSA-87 signature over `seal_body`, under `SEAL_DOMAIN`
    pub signature: Vec<u8>,
}

impl Seal {
    /// What the next seal of this key names as its `prev`.
    pub fn hash(&self) -> Hash {
        sha256(&[&seal_body(&self.key, self.prev.as_ref(), self.count, &self.root), &self.signature])
    }
}

/// The count and the root of a run of entry hashes: sha256 over a label, the count and every hash in order. The verifier holds the chain, so a
/// flat root is enough; no tree.
pub fn seal_root(hashes: &[Hash]) -> Result<(u32, Hash), Refused> {
    if hashes.is_empty() || hashes.len() > SEAL_MOST {
        return Err(Refused::SealCount);
    }
    let count = hashes.len() as u32;
    let mut all = Vec::with_capacity(24 + 4 + hashes.len() * 32);
    all.extend_from_slice(b"harmony-seal-root/1\0");
    all.extend_from_slice(&count.to_be_bytes());
    for h in hashes {
        all.extend_from_slice(h);
    }
    Ok((count, sha256(&[&all])))
}

/// The bytes a seal's signature covers: the key's name, whether a seal came before and its hash, the count, the root. 101 bytes.
pub fn seal_body(key: &Hash, prev: Option<&Hash>, count: u32, root: &Hash) -> Vec<u8> {
    let mut b = Vec::with_capacity(32 + 1 + 32 + 4 + 32);
    b.extend_from_slice(key);
    match prev {
        Some(p) => {
            b.push(1);
            b.extend_from_slice(p);
        }
        None => {
            b.push(0);
            b.extend_from_slice(&[0u8; 32]);
        }
    }
    b.extend_from_slice(&count.to_be_bytes());
    b.extend_from_slice(root);
    b
}

/// Does `seal` cover exactly `hashes`, in this order, by the key `public_key`? The first thing that fails is named.
pub fn verify_seal(public_key: &[u8], seal: &Seal, hashes: &[Hash]) -> Result<(), Refused> {
    if key_name(public_key) != seal.key {
        return Err(Refused::SealKey);
    }
    let (count, root) = seal_root(hashes)?;
    if count != seal.count || root != seal.root {
        return Err(Refused::SealRoot);
    }
    if !verify(public_key, SEAL_DOMAIN, &seal_body(&seal.key, seal.prev.as_ref(), seal.count, &seal.root), &seal.signature) {
        return Err(Refused::Signature);
    }
    Ok(())
}

#[cfg(test)]
mod verify_nest_tests {
    use super::*;

    #[test]
    fn verify_nest_body_accepts_current_and_rejects_tampered() {
        let signer = Signer::from_seed(&[7u8; SEED_LEN]).unwrap();
        let body = br#"{"seat":"sealer","type":"seal"}"#;
        let sig = signer.sign("harmony:nest", body).unwrap();
        assert!(verify_nest_body(signer.public_key(), body, &sig));
        assert!(!verify_nest_body(signer.public_key(), b"tampered", &sig));
    }
}

