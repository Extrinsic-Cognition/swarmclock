//! Canonical SwarmClock Merkle Book (`swarmclock/book-vector@v0`) bound to C-4 PoH.
//!
//! Byte-for-byte identical to `book/node/book.mjs` and
//! `swarmclock/tools/swarmclock_book.py`:
//!   - `leaf = sha256(0x00 || line_bytes)`
//!   - `node = sha256(0x01 || left || right)` (odd nodes promoted)
//!   - `empty_root = sha256(0x00)`
//!
//! Unlike the standalone book, `SwarmBook` mixes every appended leaf AND every epoch
//! Merkle root into the C-4 `PohClock`, producing PoH-timestamped Merkle checkpoints
//! with compact inclusion proofs.

use crate::poh::{sha256_bytes, sha256_parts, Hash32, PohClock, PohError};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Side {
    Left,
    Right,
}

#[inline]
pub fn leaf_hash(line: &[u8]) -> Hash32 {
    sha256_parts(&[&[0x00], line])
}

#[inline]
pub fn pair_hash(left: &Hash32, right: &Hash32) -> Hash32 {
    sha256_parts(&[&[0x01], left, right])
}

#[inline]
pub fn empty_root() -> Hash32 {
    sha256_bytes(&[0x00])
}

pub fn merkle_root(leaves: &[Hash32]) -> Hash32 {
    if leaves.is_empty() {
        return empty_root();
    }
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i + 1 < level.len() {
            next.push(pair_hash(&level[i], &level[i + 1]));
            i += 2;
        }
        if level.len() % 2 == 1 {
            next.push(level[level.len() - 1]);
        }
        level = next;
    }
    level[0]
}

pub fn merkle_proof(leaves: &[Hash32], index: usize) -> Option<Vec<(Side, Hash32)>> {
    if index >= leaves.len() {
        return None;
    }
    let mut path = Vec::new();
    let mut level = leaves.to_vec();
    let mut i = index;
    while level.len() > 1 {
        if i % 2 == 1 {
            path.push((Side::Left, level[i - 1]));
        } else if i + 1 < level.len() {
            path.push((Side::Right, level[i + 1]));
        }
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut j = 0;
        while j + 1 < level.len() {
            next.push(pair_hash(&level[j], &level[j + 1]));
            j += 2;
        }
        if level.len() % 2 == 1 {
            next.push(level[level.len() - 1]);
        }
        i /= 2;
        level = next;
    }
    Some(path)
}

pub fn verify_merkle_proof(leaf: &Hash32, path: &[(Side, Hash32)], root: &Hash32) -> bool {
    let mut h = *leaf;
    for (side, sibling) in path {
        h = match side {
            Side::Right => pair_hash(&h, sibling),
            Side::Left => pair_hash(sibling, &h),
        };
    }
    &h == root
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BookEntry {
    pub index: usize,
    pub leaf: Hash32,
    pub poh_count: u64,
    pub poh_tick: u64,
    pub poh_hash: Hash32,
    pub line: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BookProof {
    pub index: usize,
    pub leaf: Hash32,
    pub path: Vec<(Side, Hash32)>,
    pub root: Hash32,
    pub line: Vec<u8>,
}

impl BookProof {
    pub fn verify(&self, expected_root: &Hash32) -> bool {
        if leaf_hash(&self.line) != self.leaf {
            return false;
        }
        verify_merkle_proof(&self.leaf, &self.path, expected_root)
    }
}

/// PoH-bound Merkle checkpoint suitable for sealing on Solana Swarmgov (`manifest`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BookCheckpoint {
    pub epoch: u64,
    pub entries: u64,
    pub root: Hash32,
    pub poh_count: u64,
    pub poh_tick: u64,
    pub poh_hash: Hash32,
}

impl BookCheckpoint {
    /// Deterministic 32-byte manifest hash that lands in a Swarmgov proposal (`propose`),
    /// binding the SwarmClock epoch, entry count, Merkle root, and PoH checkpoint together.
    pub fn manifest_hash(&self) -> Hash32 {
        sha256_parts(&[
            b"swarmclock/checkpoint/v1",
            &self.epoch.to_le_bytes(),
            &self.entries.to_le_bytes(),
            &self.root,
            &self.poh_count.to_le_bytes(),
            &self.poh_tick.to_le_bytes(),
            &self.poh_hash,
        ])
    }
}

/// Append-only Merkle book whose every entry and epoch root is mixed into C-4 PoH.
#[derive(Clone, Debug, Default)]
pub struct SwarmBook {
    entries: Vec<BookEntry>,
    leaves: Vec<Hash32>,
    checkpoints: Vec<BookCheckpoint>,
}

impl SwarmBook {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn entries(&self) -> &[BookEntry] {
        &self.entries
    }

    pub fn checkpoints(&self) -> &[BookCheckpoint] {
        &self.checkpoints
    }

    pub fn root(&self) -> Hash32 {
        merkle_root(&self.leaves)
    }

    /// Append raw canonical bytes (e.g., serialized SwarmClock envelope) and mix its leaf into PoH.
    pub fn append(&mut self, line: Vec<u8>, clock: &mut PohClock) -> Result<BookEntry, PohError> {
        let leaf = leaf_hash(&line);
        let receipt = clock.mix_record(&leaf)?;
        let entry = BookEntry {
            index: self.entries.len(),
            leaf,
            poh_count: receipt.count,
            poh_tick: receipt.tick,
            poh_hash: receipt.hash,
            line,
        };
        self.leaves.push(leaf);
        self.entries.push(entry.clone());
        Ok(entry)
    }

    /// Seal an epoch checkpoint by computing the Merkle root and mixing it into PoH.
    pub fn seal_checkpoint(&mut self, epoch: u64, clock: &mut PohClock) -> Result<BookCheckpoint, PohError> {
        let root = self.root();
        let receipt = clock.mix_record(&root)?;
        clock.checkpoint_now();
        let cp = BookCheckpoint {
            epoch,
            entries: self.entries.len() as u64,
            root,
            poh_count: receipt.count,
            poh_tick: receipt.tick,
            poh_hash: receipt.hash,
        };
        self.checkpoints.push(cp);
        Ok(cp)
    }

    pub fn prove(&self, index: usize) -> Option<BookProof> {
        let entry = self.entries.get(index)?;
        let path = merkle_proof(&self.leaves, index)?;
        Some(BookProof {
            index,
            leaf: entry.leaf,
            path,
            root: self.root(),
            line: entry.line.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::poh::{hex_decode_32, hex_encode, verify_segments_parallel, MAX_SEGMENT};

    #[test]
    fn exact_parity_with_swarmclock_book_vector_v0() {
        let lines = [
            r#"{"i":0,"text":"line 0"}"#,
            r#"{"i":1,"text":"line 1"}"#,
            r#"{"i":2,"text":"line 2"}"#,
            r#"{"i":3,"text":"line 3"}"#,
            "header-like line with unicode: caffè",
            r#"{"i":5,"text":"line 5"}"#,
            r#"{"i":6,"text":"line 6"}"#,
            r#"{"i":7,"text":"line 7"}"#,
            r#"{"i":8,"text":"line 8"}"#,
        ];

        let mut clock = PohClock::new(crate::poh::seed_of("book-test"), 100).unwrap();
        let mut book = SwarmBook::new();
        for l in &lines {
            book.append(l.as_bytes().to_vec(), &mut clock).unwrap();
        }
        let want_root = "b9bdc7f274d006b5e7af218fd8e1e63f8c11b2e6f763c7d87008bbb25269a3f8";
        assert_eq!(hex_encode(&book.root()), want_root);

        // Check exact leaf hashes & inclusion proofs for vector indices 0, 3, 4, 8
        let expected_leaves = [
            (0usize, "2e395fa1ecd956fd8a0b1ec4c57b2daebc8e1ef4128b70ec5c1220cc125917cd", 4usize),
            (3usize, "8d734856851d922cd92d05135801e0cb8a3f81db5dc98eccdb98acf73b9e2696", 4usize),
            (4usize, "4bdc616e88e50f1e738c4e2177ca2d82e2c8202a488b0f449571c94aa08dfb61", 4usize),
            (8usize, "2ac270f730b269c22ac6d8ef79ac50a34b287c0ddbda388a49350c8b6569ad48", 1usize),
        ];
        let root = hex_decode_32(want_root).unwrap();
        for (idx, want_leaf, path_len) in expected_leaves {
            let proof = book.prove(idx).unwrap();
            assert_eq!(hex_encode(&proof.leaf), want_leaf);
            assert_eq!(proof.path.len(), path_len);
            assert!(proof.verify(&root));
        }

        // Seal checkpoint into PoH and verify the PoH chain in parallel
        let cp = book.seal_checkpoint(1, &mut clock).unwrap();
        assert_eq!(cp.root, root);
        assert_eq!(cp.entries, 9);
        clock.seal_tick();
        let rep = verify_segments_parallel(&clock.segments(), 2, MAX_SEGMENT).unwrap();
        assert_eq!(rep.total_mixins, 10); // 9 leaves + 1 checkpoint root
    }

    #[test]
    fn book_wal_replay_recovers_identical_merkle_root_and_poh_head() {
        let mut clock_a = PohClock::from_genesis("swarmclockd-v1");
        let mut book_a = SwarmBook::new();
        for i in 0..5u8 {
            book_a.append(vec![i, i ^ 0x5a, 0x77, i.wrapping_mul(13)], &mut clock_a).unwrap();
        }
        let wal: Vec<Vec<u8>> = book_a.entries().iter().map(|e| e.line.clone()).collect();

        let mut clock_b = PohClock::from_genesis("swarmclockd-v1");
        let mut book_b = SwarmBook::new();
        for line in wal {
            book_b.append(line, &mut clock_b).unwrap();
        }
        assert_eq!(book_b.len(), book_a.len());
        assert_eq!(book_b.root(), book_a.root());
        assert_eq!(clock_b.head().count, clock_a.head().count);
        assert_eq!(clock_b.head().hash, clock_a.head().hash);
    }
}
