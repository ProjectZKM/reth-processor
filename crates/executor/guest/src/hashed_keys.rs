//! Memoised keccak of trie keys.
//!
//! A block hashes the same account addresses and storage slots many times:
//! [`TrieDB`](crate::io::TrieDB) hashes both on every read, and the post-state
//! root pass hashes every changed account and slot again.  In the zkVM each of
//! those is a KeccakSponge precompile call, and that chip is about a third of a
//! block's proving area, so a repeat costs far more than the map probe that
//! avoids it (block 25955640: 17,311 of its 22,298 address and slot hashes were
//! repeats).
//!
//! The memo is a direct-mapped table per key kind: a key has one entry it can
//! be in, and a key that maps to an occupied entry replaces what is there.  A
//! probe is a few dozen instructions whatever the keys are (a general hash
//! map hashes the key with 64-bit arithmetic and grows by rehashing, which
//! on the 32-bit guest cost more than the keccak instructions it saved), and
//! a block made of colliding keys loses only the saving.  An entry holds the
//! whole key next to the digest and a hit compares all of it, so the memo
//! returns a digest only for the key that digest was computed from.
//!
//! A table is heap memory that nothing has written, taken on the first probe
//! from the zkVM's `sys_alloc_aligned`, which moves the end of the heap and
//! writes nothing.  The zkVM proves that a word outside the input region holds
//! zero until it is written, so a table starts empty without being cleared,
//! and the proof initializes and finalizes only the words a block touches: the
//! entries it used.  A static table would be part of the program image, and
//! the proof handles every word of the image on every block (two rows a word,
//! one of them in the memory shards at the end), read or not.  The zkVM does
//! not have `sys_alloc_aligned` with its `embedded` allocator, whose heap is
//! the same memory, so a guest with that allocator does not link.
//!
//! Off the zkVM the functions hash directly: the host runs one block after
//! another in one process, and a hash is cheap there.

use alloy_primitives::{keccak256, Address, B256};
use reth_trie::KeyHasher;

/// One key of `W` 32-bit words and its digest; `used == 0` marks an entry
/// that holds nothing.
#[derive(Clone, Copy)]
#[repr(C)]
pub(crate) struct Entry<const W: usize> {
    used: u32,
    key: [u32; W],
    digest: B256,
}

/// A direct-mapped memo of `N` entries, `N` a power of two, for keys of `W`
/// 32-bit words, in a table it does not own.
pub(crate) struct Memo<const W: usize, const N: usize> {
    entries: *mut Entry<W>,
}

impl<const W: usize, const N: usize> Memo<W, N> {
    /// The size of the table in bytes.
    pub(crate) const BYTES: usize = N * core::mem::size_of::<Entry<W>>();

    /// A memo in the table at `entries`.  A table whose bytes are all zero is
    /// an empty memo.
    ///
    /// # Safety
    /// `entries` points at `N` entries whose bytes were all zero when the
    /// first memo was made in them, that only memos of this `W` and `N` have
    /// written since, and that nothing else reads or writes while this memo
    /// is in use.
    pub(crate) const unsafe fn over(entries: *mut Entry<W>) -> Self {
        assert!(N.is_power_of_two() && W >= 4);
        Self { entries }
    }

    /// The entry of a key, from its last word, its first word and the two
    /// in the middle: a key that is a small number has it in the last word,
    /// and an address or a digest is spread over all of them.
    #[inline]
    fn index(key: &[u32; W]) -> usize {
        const MIX: u32 = 0x9E37_79B1;
        let mut h = key[W - 1];
        h = h.wrapping_mul(MIX) ^ key[0];
        h = h.wrapping_mul(MIX) ^ key[W / 2];
        h = h.wrapping_mul(MIX) ^ key[W / 2 - 1];
        (h.wrapping_mul(MIX) >> 16) as usize & (N - 1)
    }

    /// The digest the memo holds for exactly this key, or else `hash()`,
    /// which the memo then holds in place of the entry's earlier key.  The
    /// keys are compared word by word in line (the array comparison is a
    /// `memcmp` call).
    #[inline(always)]
    pub(crate) fn digest(&mut self, key: [u32; W], hash: impl FnOnce() -> B256) -> B256 {
        let entry = unsafe { &mut *self.entries.add(Self::index(&key)) };
        let differing = entry.key.iter().zip(&key).fold(0, |bits, (a, b)| bits | (a ^ b));
        if entry.used != 0 && differing == 0 {
            return entry.digest;
        }
        let digest = hash();
        *entry = Entry { used: 1, key, digest };
        digest
    }
}

/// The bytes of a key as 32-bit words.
#[inline]
fn words<const W: usize>(bytes: &[u8]) -> [u32; W] {
    assert!(bytes.len() == 4 * W);
    core::array::from_fn(|i| {
        u32::from_ne_bytes([bytes[4 * i], bytes[4 * i + 1], bytes[4 * i + 2], bytes[4 * i + 3]])
    })
}

#[cfg(target_os = "zkvm")]
mod memo {
    use std::{cell::Cell, ptr::null_mut};

    use alloy_primitives::{keccak256, Address, B256};

    use super::{words, Entry, Memo};

    thread_local! {
        static ADDRESSES: Cell<*mut Entry<5>> = const { Cell::new(null_mut()) };
        static SLOTS: Cell<*mut Entry<8>> = const { Cell::new(null_mut()) };
    }

    /// The memo in the table of `cell`, which is taken from the heap on the
    /// first call.  The guest has one thread and a hash does not come back
    /// here, so a table has one memo in use at a time.
    #[inline(always)]
    fn memo<const W: usize, const N: usize>(cell: &Cell<*mut Entry<W>>) -> Memo<W, N> {
        let mut entries = cell.get();
        if entries.is_null() {
            entries = unsafe { zkm_lib::sys_alloc_aligned(Memo::<W, N>::BYTES, 4) }.cast();
            cell.set(entries);
        }
        unsafe { Memo::over(entries) }
    }

    #[inline(always)]
    pub(super) fn address(address: Address) -> B256 {
        ADDRESSES.with(|cell| {
            memo::<5, 4096>(cell).digest(words(address.as_slice()), || keccak256(address))
        })
    }

    #[inline(always)]
    pub(super) fn slot(slot: B256) -> B256 {
        SLOTS.with(|cell| memo::<8, 8192>(cell).digest(words(slot.as_slice()), || keccak256(slot)))
    }
}

/// `keccak256(address)`, the account's key in the state trie.
#[inline]
pub fn hashed_address(address: Address) -> B256 {
    #[cfg(target_os = "zkvm")]
    return memo::address(address);
    #[cfg(not(target_os = "zkvm"))]
    keccak256(address)
}

/// `keccak256(slot)`, the slot's key in its storage trie.
#[inline]
pub fn hashed_slot(slot: B256) -> B256 {
    #[cfg(target_os = "zkvm")]
    return memo::slot(slot);
    #[cfg(not(target_os = "zkvm"))]
    keccak256(slot)
}

/// [`KeccakKeyHasher`](reth_trie::KeccakKeyHasher) through the memo: the
/// post-state pass hands it 20-byte addresses and 32-byte slots.
#[derive(Clone, Debug, Default)]
pub struct MemoKeyHasher;

impl KeyHasher for MemoKeyHasher {
    #[inline]
    fn hash_key<T: AsRef<[u8]>>(bytes: T) -> B256 {
        let bytes = bytes.as_ref();
        match bytes.len() {
            20 => hashed_address(Address::from_slice(bytes)),
            32 => hashed_slot(B256::from_slice(bytes)),
            _ => keccak256(bytes),
        }
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{keccak256, B256};

    use super::{words, Memo};

    /// Keys drawn from a pool larger than the memo, so that they repeat and
    /// replace each other, a third of them equal in the four words the entry
    /// is chosen from: every digest returned is the keccak of the key, and a
    /// key that differs from the entry's in any one bit is hashed.
    #[test]
    fn digests_are_those_of_a_direct_hash_under_repeats_and_replacements() {
        let mut state = 0x243f_6a88_85a3_08d3u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let pool: Vec<B256> = (0..48)
            .map(|i| {
                let mut key = [0u8; 32];
                for chunk in key.chunks_mut(8) {
                    chunk.copy_from_slice(&next().to_be_bytes());
                }
                if i % 3 == 0 {
                    for at in [0, 12, 16, 28] {
                        key[at..at + 4].copy_from_slice(&[9, 9, 9, 9]);
                    }
                }
                B256::from(key)
            })
            .collect();
        let mut table = vec![0u32; Memo::<8, 16>::BYTES / 4];
        let mut memo = unsafe { Memo::<8, 16>::over(table.as_mut_ptr().cast()) };
        let (mut hits, mut hashed) = (0u32, 0u32);
        for _ in 0..20_000 {
            let key = pool[next() as usize % pool.len()];
            let mut called = false;
            let digest = memo.digest(words(key.as_slice()), || {
                called = true;
                keccak256(key)
            });
            assert_eq!(digest, keccak256(key));
            hits += !called as u32;
            hashed += called as u32;
        }
        assert!(hits > 1000 && hashed > 1000, "{hits} hits, {hashed} hashed");

        let base = pool[0];
        for bit in 0..256 {
            let mut table = vec![0u32; Memo::<8, 1>::BYTES / 4];
            let mut memo = unsafe { Memo::<8, 1>::over(table.as_mut_ptr().cast()) };
            memo.digest(words(base.as_slice()), || keccak256(base));
            let mut other = base;
            other.0[bit / 8] ^= 1 << (bit % 8);
            let mut called = false;
            let digest = memo.digest(words(other.as_slice()), || {
                called = true;
                keccak256(other)
            });
            assert!(called, "bit {bit}");
            assert_eq!(digest, keccak256(other));
        }
    }
}
