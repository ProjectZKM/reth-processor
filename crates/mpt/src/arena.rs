//! Arena-backed Merkle Patricia trie for the guest.
//!
//! The guest used to deserialize the witness as a tree of boxed [`MptNode`]s
//! (one heap allocation and two ~112-byte copies per node, 16 of them per
//! branch) and then RLP-encode and keccak every node again to check the state
//! root.  On a reth block that was ~37 M cycles of decoding plus ~31 M of
//! hashing for ~9.6 K nodes — a third of the block.
//!
//! Here the host ships each trie as a *preorder stream* of raw RLP nodes
//! ([`WitnessState`]), and the guest builds an [`ArenaTrie`] from it in one
//! pass: nodes live in one `Vec`, children are indices, every node is
//! keccak-checked exactly once against the digest its parent carries (the
//! root against the anchor), and the verified digest is kept as the node's
//! reference so the state-root pass only re-hashes what the block mutated.
//! No per-node allocation of children, no hash-map lookups.
//!
//! [`MptNode`] stays the host-side representation; it is also the test
//! oracle for this module.

use alloy_primitives::{map::HashMap, Bytes, B256, U256};
use alloy_rlp::{Encodable, EMPTY_STRING_CODE};
use core::mem::{self, MaybeUninit};
use reth_trie::{HashedPostState, HashedStorage, TrieAccount, EMPTY_ROOT_HASH};
use serde::{Deserialize, Serialize};

use super::mpt::{
    keccak, lcp, prefix_nibs, to_encoded_path, Error, MptNode, MptNodeData, MptNodeReference,
    RlpBytes, EMPTY_ROOT,
};

/// The RLP prefix of a 32-byte string: how a trie node references a child
/// that lives outside it.
const DIGEST_STRING_CODE: u8 = EMPTY_STRING_CODE + 32;

/// Bytes of the word before each node in a witness stream.
const ENTRY_HEAD: usize = 4;

/// The state tries in witness form: for the state trie and every storage
/// trie, the root hash and a preorder stream of raw RLP nodes ([`witness_stream`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessState {
    pub state_root: B256,
    #[serde(deserialize_with = "input_bytes")]
    pub state_nodes: Bytes,
    /// One entry per storage trie, sorted by hashed address so the input
    /// bytes are reproducible.
    pub storage: Vec<StorageWitness>,
}

/// One account's storage trie in witness form: its hashed address, its root
/// and the preorder stream of its raw RLP nodes.
///
/// Bincode writes a struct as its fields in order, so this is byte-identical
/// to the `(B256, B256, Bytes)` tuple it replaced and cached inputs stay
/// readable.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageWitness {
    pub hashed_address: B256,
    pub root: B256,
    #[serde(deserialize_with = "input_bytes")]
    pub nodes: Bytes,
}

/// Deserialise a byte string into `Bytes` without copying it in the guest.
///
/// The program input is read once and leaked by `main`, so it outlives the
/// run and bincode's borrowed slices of it can be kept as they are: the
/// witness streams are 6-7 MB per reth block, and copying them out of the
/// input buffer cost ~7 M cycles.  Off the zkVM the bytes are copied.
///
/// SAFETY of the lifetime it extends: the guest leaks its input buffer
/// (crates/guest/src/main.rs), so every slice of it lives as long as the program.
pub fn input_bytes<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Bytes, D::Error> {
    struct V;
    impl<'de> serde::de::Visitor<'de> for V {
        type Value = Bytes;

        fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("a byte string")
        }

        fn visit_borrowed_bytes<E: serde::de::Error>(self, v: &'de [u8]) -> Result<Bytes, E> {
            #[cfg(target_os = "zkvm")]
            {
                let v: &'static [u8] =
                    unsafe { core::mem::transmute::<&'de [u8], &'static [u8]>(v) };
                Ok(Bytes::from_static(v))
            }
            #[cfg(not(target_os = "zkvm"))]
            {
                Ok(Bytes::copy_from_slice(v))
            }
        }

        fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Bytes, E> {
            Ok(Bytes::copy_from_slice(v))
        }

        fn visit_byte_buf<E: serde::de::Error>(self, v: Vec<u8>) -> Result<Bytes, E> {
            Ok(Bytes::from(v))
        }

        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Bytes, A::Error> {
            let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0));
            while let Some(b) = seq.next_element::<u8>()? {
                out.push(b);
            }
            Ok(Bytes::from(out))
        }
    }
    d.deserialize_bytes(V)
}

// ---------------------------------------------------------------------------
// Host side: MptNode -> preorder stream
// ---------------------------------------------------------------------------

fn is_hashed(node: &MptNode) -> bool {
    matches!(node.reference(), MptNodeReference::Digest(_))
}

/// Whether the parent references `node` by a digest that the stream resolves.
fn is_resolved(node: &MptNode) -> bool {
    is_hashed(node) && !matches!(node.as_data(), MptNodeData::Digest(_))
}

/// Emit `node` (which its parent references by digest, or the root) and,
/// recursively, every resolved descendant, in preorder.  Children inlined in
/// their parent's RLP need no entry: an inline node cannot carry a digest
/// child, so its whole subtree is inside the parent's bytes.
fn emit_node(node: &MptNode, out: &mut Vec<u8>) {
    let children: Vec<Option<&MptNode>> = match node.as_data() {
        MptNodeData::Digest(_) => return,
        MptNodeData::Branch(children) => children.iter().map(|c| c.as_deref()).collect(),
        MptNodeData::Extension(_, child) => vec![Some(child)],
        _ => vec![],
    };
    let resolved = |child: &Option<&MptNode>| child.is_some_and(is_resolved);
    let mask = children.iter().enumerate().fold(0, |m, (i, c)| m | (resolved(c) as u32) << i);
    let rlp = node.to_rlp();
    let len = u16::try_from(rlp.len()).expect("a trie node is shorter than 64 KiB");
    out.extend_from_slice(&(len as u32 | mask << 16).to_le_bytes());
    out.extend_from_slice(&rlp);
    out.resize(out.len().next_multiple_of(4), 0);
    for child in children.iter().flatten().filter(|child| is_resolved(child)) {
        emit_node(child, out);
    }
}

/// The preorder node stream of the trie rooted at `root`, empty when the root
/// is not resolved.
///
/// A node is one entry: a word that holds the length of its RLP in the low 16
/// bits and in the high 16 a mask of the children whose nodes follow (bit `i`
/// for child `i` of a branch, bit 0 for the child of an extension), then the
/// RLP, then zeros up to the next word.  Every RLP so starts at a multiple of
/// four bytes from the start of the stream.
pub fn witness_stream(root: &MptNode) -> Bytes {
    let mut out = Vec::new();
    emit_node(root, &mut out);
    out.into()
}

// ---------------------------------------------------------------------------
// Guest side: arena trie
// ---------------------------------------------------------------------------

/// The index of a node in the arena, or a slot that holds no node: [`NONE`] or
/// a digest slot.
type NodeId = u32;

/// An absent child.
const NONE: NodeId = u32::MAX;

/// A child slot whose top bit is set holds no node: the low bits are the
/// byte offset, in `ArenaTrie::stream`, of the 32-byte digest the parent's
/// RLP references (a sibling outside the witness).  The witness carries far
/// more such digests than nodes (a reth block: ~160 K digests against ~20 K
/// nodes), so they are not nodes of the arena.
const DIGEST_BIT: NodeId = 1 << 31;

/// An offset with this bit points into `ArenaTrie::heap`, one without it into
/// `ArenaTrie::stream`.
const HEAP_BIT: u32 = 1 << 31;

/// `Node::home` of a node that no RLP in the stream references by digest.
const NO_HOME: u32 = u32::MAX;

/// `Node::rlp` of a node that differs from its RLP in the stream in more than
/// the digests of its children, or that never had one there.
const NO_RLP: u32 = u32::MAX;

/// The RLP of the longest branch: a list header of three bytes, sixteen
/// digests and the empty value.
const FULL_BRANCH: usize = 532;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
enum Kind {
    Null,
    /// `body`: offset and length of the compact-encoded path (as in the RLP),
    /// then of the value.
    Leaf,
    /// `body`: offset and length of the compact-encoded path, then the child.
    Extension,
    /// `body`: the sixteen children.
    Branch,
    /// The unresolved root.
    Digest,
}

/// Where the reference of a node is: its RLP when that is shorter than 32
/// bytes, else the digest of its RLP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
enum Reference {
    /// As in the witness: `rlp..rlp + len` of the stream when `len < 32`, else
    /// the 32 bytes at `home` (for the root, the root hash).
    Witness,
    /// To be computed: the node or one below it was changed.
    Stale,
    /// The digest in `computed`.
    Digest,
    /// The first `inline` bytes of `computed`.
    Inline,
}

#[derive(Debug, Clone, Copy)]
#[repr(C)]
struct Node {
    kind: Kind,
    reference: Reference,
    /// Stream offset of the digest by which the parent's RLP in the stream
    /// references this node.  A node keeps it for as long as it is the same
    /// child of the same parent.
    home: u32,
    /// Stream offset of the node's RLP.
    rlp: u32,
    len: u32,
    inline: u32,
    /// Only the words the kind uses are ever written.
    body: [MaybeUninit<u32>; 16],
    computed: MaybeUninit<[u8; 32]>,
    /// Makes the size a power of two: the index of a node then takes a shift, not a product.
    size: [MaybeUninit<u32>; 2],
}

const _: () = assert!(mem::size_of::<Node>() == 128);

/// Where the RLP of a node is written: a buffer, or the keccak sponge.
trait NodeSink {
    fn put(&mut self, bytes: &[u8]);
}

impl NodeSink for Vec<u8> {
    #[inline]
    fn put(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }
}

/// The longest node RLP hashed without a buffer: four keccak blocks (a
/// branch of sixteen digests is 532 bytes).
const DIRECT_HASH_LEN: usize = 4 * 136 - 1;

#[cfg(target_os = "zkvm")]
impl NodeSink for zkm_lib::keccak256::Keccak256Writer<'_> {
    #[inline]
    fn put(&mut self, bytes: &[u8]) {
        self.update(bytes);
    }
}

/// Bytes of the RLP header of a list or of a string that has one.
///
/// # Panics
/// Panics if the payload is 64 KiB or longer; no trie node is.
#[inline]
fn header_length(payload: usize) -> usize {
    assert!(payload < 1 << 16, "trie node item too long");
    1 + (payload >= 56) as usize + (payload >= 256) as usize
}

/// Writes an RLP header: `short` is `0xc0` for a list and `0x80` for a string.
#[inline]
fn put_header<S: NodeSink>(short: u8, payload: usize, out: &mut S) {
    match header_length(payload) {
        1 => out.put(&[short + payload as u8]),
        2 => out.put(&[short + 56, payload as u8]),
        _ => out.put(&[short + 57, (payload >> 8) as u8, payload as u8]),
    }
}

/// Writes `bytes` as an RLP string.
#[inline]
fn put_string<S: NodeSink>(bytes: &[u8], out: &mut S) {
    if bytes.len() != 1 || bytes[0] >= EMPTY_STRING_CODE {
        put_header(EMPTY_STRING_CODE, bytes.len(), out);
    }
    out.put(bytes);
}

/// One RLP item inside a node: whether it is a list, where its payload is and
/// where the next item starts.
struct Item {
    list: bool,
    start: usize,
    end: usize,
}

/// The item at `at` of a node that ends at `end`, with the checks of
/// `alloy_rlp` (canonical headers, a payload inside the node).
fn item(stream: &[u8], at: usize, end: usize) -> Result<Item, Error> {
    let node = stream.get(at..end).ok_or(alloy_rlp::Error::InputTooShort)?;
    let mut rest = node;
    let header = alloy_rlp::Header::decode(&mut rest)?;
    if rest.len() < header.payload_length {
        return Err(alloy_rlp::Error::InputTooShort.into());
    }
    let start = end - rest.len();
    Ok(Item { list: header.list, start, end: start + header.payload_length })
}

/// Where the item after the one at `at` starts.  Nearly every item of a branch
/// is an absent child (`0x80`) or a digest (`0xa0 ..`).
#[inline]
fn next_item(stream: &[u8], at: usize, end: usize) -> Result<usize, Error> {
    match stream.get(at) {
        Some(&EMPTY_STRING_CODE) if at < end => Ok(at + 1),
        Some(&DIGEST_STRING_CODE) if at + 33 <= end => Ok(at + 33),
        _ => Ok(item(stream, at, end)?.end),
    }
}

/// A Merkle Patricia trie whose nodes live in one arena.
#[derive(Debug, Clone)]
pub struct ArenaTrie {
    nodes: Vec<Node>,
    root: NodeId,
    /// The hash of the root in the witness.
    root_hash: B256,
    /// The witness stream, which the nodes read from it point into (empty for
    /// a trie built by insertion).
    stream: Bytes,
    /// The paths and values that are not in the stream.
    heap: Vec<u8>,
    /// The nodes from the root to the one an insertion changes.
    path: Vec<NodeId>,
    /// Branches that a deletion left with a single child the witness does
    /// not resolve.  Whether such a branch becomes an extension to the child
    /// or merges into it depends on the child's kind, which a digest does
    /// not tell, so the branch stays as it is: a later insertion may give it
    /// a second child, and [`Self::try_hash`] refuses the trie otherwise.
    unsettled: Vec<NodeId>,
}

impl Default for ArenaTrie {
    fn default() -> Self {
        let mut trie = Self::empty(EMPTY_ROOT, Bytes::new(), 0);
        trie.push(Kind::Null, Reference::Stale, NO_HOME, NO_RLP, 0);
        trie
    }
}

impl ArenaTrie {
    fn empty(root_hash: B256, stream: Bytes, nodes: usize) -> Self {
        Self {
            nodes: Vec::with_capacity(nodes),
            root: 0,
            root_hash,
            stream,
            heap: Vec::new(),
            path: Vec::new(),
            unsettled: Vec::new(),
        }
    }

    /// Build the trie from its root hash and preorder node stream
    /// ([`witness_stream`]), checking every node's keccak against the digest
    /// that references it.
    ///
    /// The arena has room for a node per 64 bytes from the start: a witnessed
    /// node is a few hundred bytes on average (branches dominate), so it
    /// rarely reallocates.
    pub fn from_stream(root: B256, stream: Bytes) -> Result<Self, Error> {
        if stream.len() >= DIGEST_BIT as usize {
            return Err(Error::WitnessFormat("stream too long"));
        }
        let mut trie = Self::empty(root, stream, 0);
        trie.nodes.reserve(trie.stream.len() / 64 + 8);
        if trie.stream.is_empty() {
            trie.push(Kind::Digest, Reference::Witness, NO_HOME, NO_RLP, u32::MAX);
            return Ok(trie);
        }
        let mut pos = 0;
        trie.root = trie.read_node(&mut pos, NO_HOME)?;
        if pos != trie.stream.len() {
            return Err(Error::WitnessFormat("trailing bytes"));
        }
        Ok(trie)
    }

    #[inline]
    fn is_digest(id: NodeId) -> bool {
        id != NONE && id & DIGEST_BIT != 0
    }

    /// The digest a digest slot references.
    fn digest_at(&self, id: NodeId) -> B256 {
        let off = (id & !DIGEST_BIT) as usize;
        B256::from_slice(&self.stream[off..off + 32])
    }

    /// Adds a node, its body to be written by the caller.
    #[inline]
    fn push(&mut self, kind: Kind, reference: Reference, home: u32, rlp: u32, len: u32) -> NodeId {
        let id = self.nodes.len();
        if id == self.nodes.capacity() {
            self.nodes.reserve(1);
        }
        unsafe {
            let node = self.nodes.as_mut_ptr().add(id);
            (&raw mut (*node).kind).write(kind);
            (&raw mut (*node).reference).write(reference);
            (&raw mut (*node).home).write(home);
            (&raw mut (*node).rlp).write(rlp);
            (&raw mut (*node).len).write(len);
            (&raw mut (*node).inline).write(0);
            self.nodes.set_len(id + 1);
        }
        id as NodeId
    }

    /// The word `i` of the body of the node `id`, which its kind has written.
    #[inline]
    fn word(&self, id: NodeId, i: usize) -> u32 {
        let node = &self.nodes[id as usize];
        debug_assert!(match node.kind {
            Kind::Leaf => i < 4,
            Kind::Extension => i < 3,
            Kind::Branch => i < 16,
            Kind::Null | Kind::Digest => false,
        });
        unsafe { node.body[i].assume_init() }
    }

    #[inline]
    fn children(&self, id: NodeId) -> &[NodeId; 16] {
        let node = &self.nodes[id as usize];
        debug_assert!(node.kind == Kind::Branch);
        unsafe { &*node.body.as_ptr().cast() }
    }

    #[inline]
    fn set_body<const N: usize>(&mut self, id: NodeId, kind: Kind, body: [u32; N]) {
        let node = &mut self.nodes[id as usize];
        node.kind = kind;
        for (slot, word) in node.body.iter_mut().zip(body) {
            slot.write(word);
        }
    }

    #[inline]
    fn set_child(&mut self, id: NodeId, i: usize, child: NodeId) {
        self.nodes[id as usize].body[i].write(child);
    }

    /// The bytes at an offset of the stream or of the heap.
    #[inline]
    fn bytes(&self, off: u32, len: u32) -> &[u8] {
        if off & HEAP_BIT == 0 {
            &self.stream[off as usize..][..len as usize]
        } else {
            &self.heap[(off & !HEAP_BIT) as usize..][..len as usize]
        }
    }

    /// The compact-encoded path of the leaf or extension `id`.
    #[inline]
    fn prefix(&self, id: NodeId) -> &[u8] {
        self.bytes(self.word(id, 0), self.word(id, 1))
    }

    /// The value of the leaf `id`.
    #[inline]
    fn value(&self, id: NodeId) -> &[u8] {
        self.bytes(self.word(id, 2), self.word(id, 3))
    }

    // -- the witness stream --------------------------------------------------

    /// Reads the entry at `pos` of the stream, the node that the RLP of its
    /// parent references by the digest at `home`, and the entries of its
    /// descendants.
    fn read_node(&mut self, pos: &mut usize, home: u32) -> Result<NodeId, Error> {
        let stream = &self.stream[..];
        let head = stream.get(*pos..*pos + ENTRY_HEAD);
        let head = head.ok_or(Error::WitnessFormat("truncated stream"))?;
        let head = u32::from_le_bytes(head.try_into().expect("4 bytes"));
        let (start, len) = (*pos + ENTRY_HEAD, (head & 0xffff) as usize);
        let node = stream.get(start..start + len).ok_or(Error::WitnessFormat("truncated node"))?;
        *pos = (start + len).next_multiple_of(4);

        let expected: &[u8; 32] = if home == NO_HOME {
            &self.root_hash.0
        } else {
            stream[home as usize..][..32].try_into().expect("32 bytes")
        };
        if !eq32(&keccak(node), expected) {
            return Err(Error::WitnessNodeMismatch(B256::from(*expected)));
        }
        if len < 32 && home != NO_HOME {
            return Err(Error::WitnessFormat("a digest references a node shorter than one"));
        }
        self.decode(start, len, home, head >> 16, pos)
    }

    /// Decodes the node whose RLP is the `len` bytes at `start` of the stream.
    /// `resolved` is the mask of the children whose entries follow at `pos`.
    ///
    /// A node is either 2 items (leaf or extension) or 17 (a branch), and the
    /// first two tell them apart: a second item that does not end the payload
    /// means a branch.
    fn decode(
        &mut self,
        start: usize,
        len: usize,
        home: u32,
        resolved: u32,
        pos: &mut usize,
    ) -> Result<NodeId, Error> {
        let end = start + len;
        let node = &self.stream[start..end];
        let first = match *node {
            [0xf9, high, low, ..]
                if high != 0 && ((high as usize) << 8 | low as usize) + 3 == len =>
            {
                start + 3
            }
            [0xf8, payload, ..] if payload >= 56 && payload as usize + 2 == len => start + 2,
            [short @ 0xc0..=0xf7, ..] if (short - 0xc0) as usize + 1 == len => start + 1,
            [EMPTY_STRING_CODE] => {
                let id = self.push(Kind::Null, Reference::Witness, home, NO_RLP, len as u32);
                self.nodes[id as usize].rlp = start as u32;
                return Ok(id);
            }
            _ => return Err(Error::WitnessFormat("a node is one list and nothing after it")),
        };

        let second = next_item(&self.stream, first, end)?;
        if next_item(&self.stream, second, end)? != end {
            let id = self.push(Kind::Branch, Reference::Witness, home, start as u32, len as u32);
            self.decode_branch(id, first, end, resolved, pos)?;
            return Ok(id);
        }

        let path = item(&self.stream, first, end)?;
        let target = item(&self.stream, second, end)?;
        if path.list || path.start == path.end {
            return Err(alloy_rlp::Error::UnexpectedList.into());
        }
        let prefix = [path.start as u32, (path.end - path.start) as u32];
        if self.stream[path.start] & 0x20 != 0 {
            if target.list {
                return Err(alloy_rlp::Error::UnexpectedList.into());
            }
            let id = self.push(Kind::Leaf, Reference::Witness, home, start as u32, len as u32);
            let value = [target.start as u32, (target.end - target.start) as u32];
            self.set_body(id, Kind::Leaf, [prefix[0], prefix[1], value[0], value[1]]);
            return Ok(id);
        }
        let id = self.push(Kind::Extension, Reference::Witness, home, start as u32, len as u32);
        self.set_body(id, Kind::Extension, [prefix[0], prefix[1], NONE]);
        let child = if target.list {
            self.decode_inline(second, target.end, pos)?
        } else if target.end - target.start != 32 {
            return Err(Error::WitnessFormat("extension without child"));
        } else if resolved & 1 != 0 {
            self.read_node(pos, target.start as u32)?
        } else {
            DIGEST_BIT | target.start as NodeId
        };
        self.set_child(id, 2, child);
        Ok(id)
    }

    /// Decodes a child that is in line in the RLP of its parent.
    fn decode_inline(
        &mut self,
        start: usize,
        end: usize,
        pos: &mut usize,
    ) -> Result<NodeId, Error> {
        if end - start >= 32 {
            return Err(Error::WitnessFormat("an inline node of a digest's length or more"));
        }
        self.decode(start, end - start, NO_HOME, 0, pos)
    }

    /// Reads the children of the branch `id`, whose items start at `first`, and
    /// checks that they are sixteen and that an empty value ends the node.
    ///
    /// An item takes at most 33 bytes, so in a stream that holds
    /// [`FULL_BRANCH`] bytes from the start of the node no read of the loop
    /// leaves the stream, and the loop tests no bound: an item that starts at
    /// or past `end` leaves the walk past the one place that the last test
    /// takes.  A node nearer to the end of the stream is read from a copy with
    /// zeros after it, whose digests are then found in the stream.
    fn decode_branch(
        &mut self,
        id: NodeId,
        first: usize,
        end: usize,
        resolved: u32,
        pos: &mut usize,
    ) -> Result<(), Error> {
        let mut copy = MaybeUninit::<[u8; 2 * FULL_BRANCH]>::uninit();
        let items: *const u8 = if first + FULL_BRANCH <= self.stream.len() {
            self.stream[first..].as_ptr()
        } else {
            let copy = copy.write([0; 2 * FULL_BRANCH]);
            copy[..end - first].copy_from_slice(&self.stream[first..end]);
            copy.as_ptr()
        };
        let to_slot = (first + 1).wrapping_sub(items as usize);
        let mut item_at = items;
        let mut i = 0;
        while i < 16 {
            let mut slot = unsafe { self.nodes.as_mut_ptr().add(id as usize) }
                .cast::<u8>()
                .wrapping_add(mem::offset_of!(Node, body) + 4 * i)
                .cast::<u32>();
            let slots_end = slot.wrapping_add(16 - i);
            while slot < slots_end {
                unsafe {
                    match *item_at {
                        DIGEST_STRING_CODE => {
                            let digest = (item_at as usize).wrapping_add(to_slot);
                            slot.write(DIGEST_BIT | digest as NodeId);
                            item_at = item_at.add(33);
                        }
                        EMPTY_STRING_CODE => {
                            slot.write(NONE);
                            item_at = item_at.add(1);
                        }
                        _ => break,
                    }
                }
                slot = slot.wrapping_add(1);
            }
            i = 16 - unsafe { slots_end.offset_from(slot) } as usize;
            if i < 16 {
                let at = first + (item_at as usize - items as usize);
                let child = item(&self.stream, at, end)?;
                if !child.list {
                    return Err(alloy_rlp::Error::UnexpectedLength.into());
                }
                let node = self.decode_inline(at, child.end, pos)?;
                self.set_child(id, i, node);
                item_at = item_at.wrapping_add(child.end - at);
                i += 1;
            }
        }
        let at = first + (item_at as usize - items as usize);
        if at + 1 != end || self.stream[at] != EMPTY_STRING_CODE {
            return Err(Error::WitnessFormat("a branch is sixteen children and an empty value"));
        }

        let mut resolved = resolved;
        while resolved != 0 {
            let i = resolved.trailing_zeros() as usize;
            resolved &= resolved - 1;
            let slot = self.word(id, i);
            if !Self::is_digest(slot) {
                return Err(Error::WitnessFormat("an entry for a child without a digest"));
            }
            let child = self.read_node(pos, slot & !DIGEST_BIT)?;
            self.set_child(id, i, child);
        }
        Ok(())
    }

    // -- reads ---------------------------------------------------------------

    /// The value stored under `key`, if any.
    pub fn get(&self, key: &[u8]) -> Result<Option<&[u8]>, Error> {
        let nibbles = 2 * key.len();
        let (mut id, mut depth) = (self.root, 0);
        loop {
            if Self::is_digest(id) {
                return Err(Error::NodeNotResolved(self.digest_at(id)));
            }
            match self.nodes[id as usize].kind {
                Kind::Null => return Ok(None),
                Kind::Branch => {
                    if depth == nibbles {
                        return Ok(None);
                    }
                    id = self.children(id)[nibble(key, depth)];
                    depth += 1;
                    if id == NONE {
                        return Ok(None);
                    }
                }
                Kind::Leaf => {
                    let found = match_prefix(self.prefix(id), key, depth) == Some(nibbles);
                    return Ok(found.then(|| self.value(id)));
                }
                Kind::Extension => match match_prefix(self.prefix(id), key, depth) {
                    Some(next) => {
                        depth = next;
                        id = self.word(id, 2);
                    }
                    None => return Ok(None),
                },
                Kind::Digest => return Err(Error::NodeNotResolved(self.root_hash)),
            }
        }
    }

    /// The RLP-decoded value stored under `key`, if any.
    pub fn get_rlp<T: alloy_rlp::Decodable>(&self, key: &[u8]) -> Result<Option<T>, Error> {
        match self.get(key)? {
            Some(mut bytes) => Ok(Some(T::decode(&mut bytes)?)),
            None => Ok(None),
        }
    }

    /// Whether the trie holds no key.
    pub fn is_empty(&self) -> bool {
        self.nodes[self.root as usize].kind == Kind::Null
    }

    /// Remove every key.
    pub fn clear(&mut self) {
        self.set_null(self.root);
        self.unsettled.clear();
    }

    // -- hashing -------------------------------------------------------------

    /// The root hash.
    ///
    /// # Panics
    /// Panics where [`Self::try_hash`] returns an error.
    pub fn hash(&mut self) -> B256 {
        self.try_hash().expect("the last child of a collapsed branch is in the witness")
    }

    /// The root hash, or [`Error::NodeNotResolved`] when a deletion left a
    /// branch with a single child that the witness does not resolve: the
    /// root then depends on the kind of that child.
    pub fn try_hash(&mut self) -> Result<B256, Error> {
        for id in &self.unsettled {
            if self.nodes[*id as usize].kind == Kind::Branch {
                let mut present = self.children(*id).iter().filter(|child| **child != NONE);
                if let (Some(child), None) = (present.next(), present.next()) {
                    let digest =
                        if Self::is_digest(*child) { self.digest_at(*child) } else { B256::ZERO };
                    return Err(Error::NodeNotResolved(digest));
                }
            }
        }
        self.unsettled.clear();
        if self.is_empty() {
            return Ok(EMPTY_ROOT);
        }
        self.settle(self.root);
        let root = &self.nodes[self.root as usize];
        Ok(match root.reference {
            Reference::Witness => self.root_hash,
            Reference::Digest => B256::from(*computed(root)),
            Reference::Inline => keccak(&computed(root)[..root.inline as usize]).into(),
            Reference::Stale => unreachable!("the root is settled"),
        })
    }

    /// Computes the reference of the node `id` if it is stale.
    fn settle(&mut self, id: NodeId) {
        let node = &self.nodes[id as usize];
        if node.reference != Reference::Stale {
            return;
        }
        if node.kind == Kind::Branch && node.rlp != NO_RLP && self.settle_patched(id) {
            return;
        }

        let payload = self.payload_length(id);
        let total = header_length(payload) + payload;
        if total >= 32 {
            let digest = self.hash_node(id, payload, total);
            self.set_digest(id, digest);
            return;
        }
        let mut out = Vec::with_capacity(total);
        self.write_node(id, payload, &mut out);
        let mut bytes = [0; 32];
        bytes[..total].copy_from_slice(&out);
        let node = &mut self.nodes[id as usize];
        node.computed.write(bytes);
        node.inline = total as u32;
        node.reference = Reference::Inline;
    }

    #[inline]
    fn set_digest(&mut self, id: NodeId, digest: [u8; 32]) {
        let node = &mut self.nodes[id as usize];
        node.computed.write(digest);
        node.reference = Reference::Digest;
    }

    /// Hashes the branch `id` as its RLP in the stream with the digests of the
    /// changed children in place, if it differs from that in nothing else.
    ///
    /// A branch keeps `rlp` for as long as its slots are the ones it was read
    /// with, so the sixteen items have the lengths they have there.  A changed
    /// child is a node with a `home`, the offset of its old digest in this
    /// RLP, whose new reference is a digest too: every other byte is the
    /// same.  A child in line, before or after, makes the function give up.
    fn settle_patched(&mut self, id: NodeId) -> bool {
        let (rlp, len) = {
            let node = &self.nodes[id as usize];
            (node.rlp as usize, node.len as usize)
        };
        if !(32..=FULL_BRANCH).contains(&len) {
            return false;
        }
        let mut changed = [0; 16];
        let mut n = 0;
        for i in 0..16 {
            let child = self.word(id, i);
            if child & DIGEST_BIT != 0 || self.nodes[child as usize].reference == Reference::Witness
            {
                continue;
            }
            self.settle(child);
            let node = &self.nodes[child as usize];
            if node.reference != Reference::Digest || node.home == NO_HOME {
                return false;
            }
            changed[n] = child;
            n += 1;
        }

        let node = &self.stream[rlp..rlp + len];
        let changes = changed[..n].iter().map(|child| {
            let child = &self.nodes[*child as usize];
            (child.home as usize - rlp, computed(child))
        });
        let digest = keccak_patched(node, changes);
        self.set_digest(id, digest);
        true
    }

    /// Length of the reference of a child, which is settled first.
    fn reference_length(&mut self, id: NodeId) -> usize {
        if Self::is_digest(id) {
            return 33;
        }
        self.settle(id);
        let node = &self.nodes[id as usize];
        match node.reference {
            Reference::Witness if node.len < 32 => node.len as usize,
            Reference::Inline => node.inline as usize,
            _ => 33,
        }
    }

    /// Keccak-256 of the RLP of the node `id`, of `total` bytes; up to
    /// `DIRECT_HASH_LEN` bytes it is written straight into the sponge words of
    /// the keccak precompile.
    #[cfg(target_os = "zkvm")]
    fn hash_node(&self, id: NodeId, payload: usize, total: usize) -> [u8; 32] {
        use zkm_lib::keccak256::Keccak256Writer;
        if total > DIRECT_HASH_LEN {
            let mut out = Vec::with_capacity(total);
            self.write_node(id, payload, &mut out);
            return keccak(&out);
        }
        let mut words = [MaybeUninit::<u32>::uninit(); Keccak256Writer::words_for(DIRECT_HASH_LEN)];
        let mut writer = Keccak256Writer::new(&mut words);
        self.write_node(id, payload, &mut writer);
        writer.finalize()
    }

    /// Keccak-256 of the RLP of the node `id`, of `total` bytes.
    #[cfg(not(target_os = "zkvm"))]
    fn hash_node(&self, id: NodeId, payload: usize, total: usize) -> [u8; 32] {
        let mut out = Vec::with_capacity(total);
        self.write_node(id, payload, &mut out);
        assert_eq!(out.len(), total);
        keccak(&out)
    }

    /// Length of the RLP payload of the leaf, extension or branch `id`.  The
    /// references of its children are settled on return.
    fn payload_length(&mut self, id: NodeId) -> usize {
        match self.nodes[id as usize].kind {
            Kind::Leaf => self.prefix(id).length() + self.value(id).length(),
            Kind::Extension => self.prefix(id).length() + self.reference_length(self.word(id, 2)),
            Kind::Branch => {
                let children = *self.children(id);
                let length = |child| if child == NONE { 1 } else { self.reference_length(child) };
                1 + children.into_iter().map(length).sum::<usize>()
            }
            Kind::Null | Kind::Digest => unreachable!("the node has no payload"),
        }
    }

    /// Writes the RLP of the leaf, extension or branch `id`, whose payload is
    /// `payload` bytes and whose children are settled.
    fn write_node<S: NodeSink>(&self, id: NodeId, payload: usize, out: &mut S) {
        put_header(alloy_rlp::EMPTY_LIST_CODE, payload, out);
        match self.nodes[id as usize].kind {
            Kind::Leaf => {
                put_string(self.prefix(id), out);
                put_string(self.value(id), out);
            }
            Kind::Extension => {
                put_string(self.prefix(id), out);
                self.write_children(&[self.word(id, 2)], out);
            }
            Kind::Branch => {
                self.write_children(self.children(id), out);
                out.put(&[EMPTY_STRING_CODE]);
            }
            Kind::Null | Kind::Digest => unreachable!("the node has no payload"),
        }
    }

    /// The stream offset of the digest that references a child, if it is the
    /// one the witness has.
    #[inline]
    fn witness_digest(&self, child: NodeId) -> Option<usize> {
        if child == NONE {
            return None;
        }
        if child & DIGEST_BIT != 0 {
            return Some((child & !DIGEST_BIT) as usize);
        }
        let node = &self.nodes[child as usize];
        (node.reference == Reference::Witness && node.len >= 32).then_some(node.home as usize)
    }

    /// Writes the RLP references of `children`, absent ones as empty strings.
    ///
    /// The byte before a digest in the stream is the string prefix `0xa0`: a
    /// digest slot and a `home` are only ever made from such an item.  The
    /// children that a branch read from the witness keeps are next to each
    /// other there, with the `0x80` of an absent child between them, so a run
    /// of such children is one copy out of the stream.
    fn write_children<S: NodeSink>(&self, children: &[NodeId], out: &mut S) {
        let stream = &self.stream[..];
        let mut i = 0;
        while i < children.len() {
            let child = children[i];
            i += 1;
            if child == NONE {
                out.put(&[EMPTY_STRING_CODE]);
            } else if let Some(digest) = self.witness_digest(child) {
                let start = digest - 1;
                let mut end = digest + 32;
                while i < children.len() {
                    if children[i] == NONE {
                        if stream.get(end) != Some(&EMPTY_STRING_CODE) {
                            break;
                        }
                        end += 1;
                    } else if self.witness_digest(children[i]) == Some(end + 1) {
                        end += 33;
                    } else {
                        break;
                    }
                    i += 1;
                }
                out.put(&stream[start..end]);
            } else {
                let node = &self.nodes[child as usize];
                match node.reference {
                    Reference::Witness => {
                        out.put(&stream[node.rlp as usize..][..node.len as usize])
                    }
                    Reference::Digest => {
                        out.put(&[DIGEST_STRING_CODE]);
                        out.put(computed(node));
                    }
                    Reference::Inline => out.put(&computed(node)[..node.inline as usize]),
                    Reference::Stale => unreachable!("the child is settled"),
                }
            }
        }
    }

    // -- writes --------------------------------------------------------------

    /// Puts bytes on the heap: their offset and length.
    #[inline]
    fn store(&mut self, bytes: &[u8]) -> [u32; 2] {
        let off = self.heap.len() as u32;
        self.heap.extend_from_slice(bytes);
        [HEAP_BIT | off, bytes.len() as u32]
    }

    /// Puts the compact encoding of the nibbles of `key` from `depth` on, the
    /// path of a leaf, on the heap.
    fn store_tail(&mut self, key: &[u8], depth: usize) -> [u32; 2] {
        let off = self.heap.len();
        if depth % 2 == 0 {
            self.heap.push(0x20);
        } else {
            self.heap.push(0x30 | key[depth / 2] & 0xf);
        }
        self.heap.extend_from_slice(&key[depth.div_ceil(2)..]);
        [HEAP_BIT | off as u32, (self.heap.len() - off) as u32]
    }

    /// Makes `id` the empty node.
    fn set_null(&mut self, id: NodeId) {
        let node = &mut self.nodes[id as usize];
        node.kind = Kind::Null;
        node.reference = Reference::Stale;
        node.rlp = NO_RLP;
    }

    /// A new leaf, extension or branch.
    #[inline]
    fn node<const N: usize>(&mut self, kind: Kind, body: [u32; N]) -> NodeId {
        let id = self.push(kind, Reference::Stale, NO_HOME, NO_RLP, 0);
        self.set_body(id, kind, body);
        id
    }

    /// A new leaf for the path `nibs`.
    fn leaf(&mut self, nibs: &[u8], value: [u32; 2]) -> NodeId {
        let path = self.store(&to_encoded_path(nibs, true));
        self.node(Kind::Leaf, [path[0], path[1], value[0], value[1]])
    }

    /// Insert or update `key`; `true` if the trie changed.
    pub fn insert(&mut self, key: &[u8], value: Vec<u8>) -> Result<bool, Error> {
        assert!(!value.is_empty(), "value must not be empty");
        let value = self.store(&value);
        self.insert_stored(key, value)
    }

    /// Insert or update `key` with the RLP encoding of `value`.
    pub fn insert_rlp(&mut self, key: &[u8], value: impl Encodable) -> Result<bool, Error> {
        let off = self.heap.len();
        value.encode(&mut self.heap);
        let len = self.heap.len() - off;
        self.insert_stored(key, [HEAP_BIT | off as u32, len as u32])
    }

    fn insert_stored(&mut self, key: &[u8], value: [u32; 2]) -> Result<bool, Error> {
        let nibbles = 2 * key.len();
        self.path.clear();
        let (mut id, mut depth) = (self.root, 0);
        loop {
            if Self::is_digest(id) {
                return Err(Error::NodeNotResolved(self.digest_at(id)));
            }
            match self.nodes[id as usize].kind {
                Kind::Null => {
                    let path = self.store_tail(key, depth);
                    self.set_body(id, Kind::Leaf, [path[0], path[1], value[0], value[1]]);
                    break;
                }
                Kind::Branch => {
                    if depth == nibbles {
                        return Err(Error::ValueInBranch);
                    }
                    let i = nibble(key, depth);
                    let child = self.children(id)[i];
                    depth += 1;
                    if child == NONE {
                        let path = self.store_tail(key, depth);
                        let leaf = self.node(Kind::Leaf, [path[0], path[1], value[0], value[1]]);
                        self.set_child(id, i, leaf);
                        self.nodes[id as usize].rlp = NO_RLP;
                        break;
                    }
                    self.path.push(id);
                    id = child;
                }
                Kind::Leaf => {
                    if match_prefix(self.prefix(id), key, depth) == Some(nibbles) {
                        if self.value(id) == self.bytes(value[0], value[1]) {
                            return Ok(false);
                        }
                        self.set_child(id, 2, value[0]);
                        self.set_child(id, 3, value[1]);
                        break;
                    }
                    let own = prefix_nibs(self.prefix(id));
                    let new = key_nibs(key, depth);
                    let common = lcp(&own, &new);
                    if common == own.len() || common == new.len() {
                        return Err(Error::ValueInBranch);
                    }
                    let old_value = [self.word(id, 2), self.word(id, 3)];
                    let mut children = [NONE; 16];
                    children[own[common] as usize] = self.leaf(&own[common + 1..], old_value);
                    children[new[common] as usize] = self.leaf(&new[common + 1..], value);
                    self.replace_with_branch(id, &own[..common], children);
                    break;
                }
                Kind::Extension => {
                    if let Some(next) = match_prefix(self.prefix(id), key, depth) {
                        self.path.push(id);
                        depth = next;
                        id = self.word(id, 2);
                        continue;
                    }
                    let own = prefix_nibs(self.prefix(id));
                    let new = key_nibs(key, depth);
                    let common = lcp(&own, &new);
                    if common == new.len() {
                        return Err(Error::ValueInBranch);
                    }
                    let child = self.word(id, 2);
                    let mut children = [NONE; 16];
                    children[own[common] as usize] = if common + 1 < own.len() {
                        let path = self.store(&to_encoded_path(&own[common + 1..], false));
                        self.node(Kind::Extension, [path[0], path[1], child])
                    } else {
                        child
                    };
                    children[new[common] as usize] = self.leaf(&new[common + 1..], value);
                    self.replace_with_branch(id, &own[..common], children);
                    break;
                }
                Kind::Digest => return Err(Error::NodeNotResolved(self.root_hash)),
            }
        }
        self.nodes[id as usize].reference = Reference::Stale;
        for id in &self.path {
            self.nodes[*id as usize].reference = Reference::Stale;
        }
        Ok(true)
    }

    /// Node `id` becomes `branch`, under an extension for `prefix_nibs` when
    /// that is non-empty.
    fn replace_with_branch(&mut self, id: NodeId, prefix_nibs: &[u8], children: [NodeId; 16]) {
        if prefix_nibs.is_empty() {
            self.set_body(id, Kind::Branch, children);
        } else {
            let branch = self.node(Kind::Branch, children);
            let path = self.store(&to_encoded_path(prefix_nibs, false));
            self.set_body(id, Kind::Extension, [path[0], path[1], branch]);
        }
        self.nodes[id as usize].rlp = NO_RLP;
    }

    /// Delete `key`; `true` if it was present.
    pub fn delete(&mut self, key: &[u8]) -> Result<bool, Error> {
        self.delete_below(self.root, key, 0)
    }

    /// Deletes the nibbles of `key` from `depth` on below the node `id`.
    ///
    /// A branch left with one child collapses into it: a leaf or an extension
    /// takes the branch's nibble into its path, a branch goes under an
    /// extension for that nibble.  A child the witness does not resolve could
    /// be either, so the branch then stays as it is and is listed in
    /// `unsettled`.  The child of a branch is never empty, and an unresolved
    /// one is a digest slot, not a node.  An extension points to a branch or a
    /// digest: it merges with a leaf or an extension that its child became.
    fn delete_below(&mut self, id: NodeId, key: &[u8], depth: usize) -> Result<bool, Error> {
        if Self::is_digest(id) {
            return Err(Error::NodeNotResolved(self.digest_at(id)));
        }
        match self.nodes[id as usize].kind {
            Kind::Null => return Ok(false),
            Kind::Branch => {
                if depth == 2 * key.len() {
                    return Err(Error::ValueInBranch);
                }
                let i = nibble(key, depth);
                let child = self.children(id)[i];
                if child == NONE || !self.delete_below(child, key, depth + 1)? {
                    return Ok(false);
                }
                if self.nodes[child as usize].kind == Kind::Null {
                    self.set_child(id, i, NONE);
                    self.nodes[id as usize].rlp = NO_RLP;
                }
                self.collapse_branch(id);
            }
            Kind::Leaf => {
                if match_prefix(self.prefix(id), key, depth) != Some(2 * key.len()) {
                    return Ok(false);
                }
                self.set_null(id);
            }
            Kind::Extension => {
                let Some(next) = match_prefix(self.prefix(id), key, depth) else {
                    return Ok(false);
                };
                let child = self.word(id, 2);
                if !self.delete_below(child, key, next)? {
                    return Ok(false);
                }
                match self.nodes[child as usize].kind {
                    Kind::Null => self.set_null(id),
                    Kind::Leaf | Kind::Extension => {
                        let own = prefix_nibs(self.prefix(id));
                        self.merge_child(id, &own, child);
                    }
                    Kind::Branch | Kind::Digest => {}
                }
            }
            Kind::Digest => return Err(Error::NodeNotResolved(self.root_hash)),
        }
        self.nodes[id as usize].reference = Reference::Stale;
        Ok(true)
    }

    /// Collapses the branch `id` if it has one child.
    fn collapse_branch(&mut self, id: NodeId) {
        let mut remaining =
            self.children(id).iter().enumerate().filter(|(_, child)| **child != NONE);
        let (index, orphan) =
            remaining.next().map(|(i, child)| (i as u8, *child)).expect("a branch has a child");
        if remaining.next().is_some() {
            return;
        }
        if Self::is_digest(orphan) {
            self.unsettled.push(id);
            return;
        }
        match self.nodes[orphan as usize].kind {
            Kind::Leaf | Kind::Extension => self.merge_child(id, &[index], orphan),
            Kind::Branch => {
                let path = self.store(&to_encoded_path(&[index], false));
                self.set_body(id, Kind::Extension, [path[0], path[1], orphan]);
                self.nodes[id as usize].rlp = NO_RLP;
            }
            Kind::Null | Kind::Digest => unreachable!("the child of a branch"),
        }
    }

    /// Node `id` becomes its child `child`, a leaf or an extension, with `nibs`
    /// before the child's path.
    fn merge_child(&mut self, id: NodeId, nibs: &[u8], child: NodeId) {
        let kind = self.nodes[child as usize].kind;
        let mut path = nibs.to_vec();
        path.extend(prefix_nibs(self.prefix(child)));
        let path = self.store(&to_encoded_path(&path, kind == Kind::Leaf));
        let target = self.word(child, 2);
        if kind == Kind::Leaf {
            let len = self.word(child, 3);
            self.set_body(id, kind, [path[0], path[1], target, len]);
        } else {
            self.set_body(id, kind, [path[0], path[1], target]);
        }
        self.nodes[id as usize].rlp = NO_RLP;
        self.set_null(child);
    }
}

/// The bytes that [`ArenaTrie::settle`] computed for a node whose reference is
/// a digest or in line.
#[inline]
fn computed(node: &Node) -> &[u8; 32] {
    debug_assert!(matches!(node.reference, Reference::Digest | Reference::Inline));
    unsafe { node.computed.assume_init_ref() }
}

/// Keccak-256 of `node`, of at most [`FULL_BRANCH`] bytes, with each digest of
/// `changes` in place of the 32 bytes at its offset.
fn keccak_patched<'a>(
    node: &[u8],
    changes: impl Iterator<Item = (usize, &'a [u8; 32])>,
) -> [u8; 32] {
    #[cfg(target_os = "zkvm")]
    {
        use zkm_lib::keccak256::{Keccak256Rehash, Keccak256Writer};
        let mut words = [MaybeUninit::<u32>::uninit(); Keccak256Writer::words_for(FULL_BRANCH)];
        let mut rehash = Keccak256Rehash::new(node, &mut words);
        for (at, digest) in changes {
            rehash.set(at, digest);
        }
        rehash.finalize()
    }
    #[cfg(not(target_os = "zkvm"))]
    {
        let mut node = node.to_vec();
        for (at, digest) in changes {
            node[at..at + 32].copy_from_slice(digest);
        }
        keccak(&node)
    }
}

/// 32-byte equality as eight word compares: the generic `memcmp` takes the
/// byte loop for these stack arrays.
#[inline]
fn eq32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut acc = 0u32;
    for i in (0..32).step_by(4) {
        acc |= u32::from_ne_bytes([a[i], a[i + 1], a[i + 2], a[i + 3]]) ^
            u32::from_ne_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
    }
    acc == 0
}

/// The nibble `i` of `key`, the high one of a byte first.
#[inline]
fn nibble(key: &[u8], i: usize) -> usize {
    (key[i / 2] >> (4 * (!i & 1))) as usize & 0xf
}

/// The nibbles of `key` from `depth` on.
fn key_nibs(key: &[u8], depth: usize) -> Vec<u8> {
    (depth..2 * key.len()).map(|i| nibble(key, i) as u8).collect()
}

/// The depth after the nibbles of the compact-encoded `prefix`, if `key` has
/// them from `depth` on.
#[inline]
fn match_prefix(prefix: &[u8], key: &[u8], depth: usize) -> Option<usize> {
    let (first, tail) = prefix.split_first()?;
    let mut depth = depth;
    let end = depth + (first >> 4 & 1) as usize + 2 * tail.len();
    if end > 2 * key.len() {
        return None;
    }
    if first & 0x10 != 0 {
        if nibble(key, depth) != (first & 0xf) as usize {
            return None;
        }
        depth += 1;
    }
    let same = if depth % 2 == 0 {
        key[depth / 2..][..tail.len()] == *tail
    } else {
        tail.iter().enumerate().all(|(i, byte)| {
            nibble(key, depth + 2 * i) == (byte >> 4) as usize &&
                nibble(key, depth + 2 * i + 1) == (byte & 0xf) as usize
        })
    };
    same.then_some(end)
}

// ---------------------------------------------------------------------------
// The guest's state: arena tries + the update logic of `EthereumState`
// ---------------------------------------------------------------------------

/// State and storage tries materialised from a [`WitnessState`].
#[derive(Debug, Clone, Default)]
pub struct ArenaState {
    pub state_trie: ArenaTrie,
    pub storage_tries: HashMap<B256, ArenaTrie>,
}

impl ArenaState {
    /// Build every trie, checking each node against the digest that references
    /// it and each trie against its root; the state root is checked against
    /// `witness.state_root`, the storage roots against the account leaves.
    pub fn from_witness(witness: &WitnessState) -> Result<Self, Error> {
        let state_trie = ArenaTrie::from_stream(witness.state_root, witness.state_nodes.clone())?;
        let mut storage_tries =
            HashMap::with_capacity_and_hasher(witness.storage.len(), Default::default());
        for StorageWitness { hashed_address, root, nodes } in &witness.storage {
            let expected = state_trie
                .get_rlp::<TrieAccount>(hashed_address.as_slice())?
                .map_or(EMPTY_ROOT_HASH, |a| a.storage_root);
            if *root != expected {
                return Err(Error::WitnessNodeMismatch(expected));
            }
            storage_tries.insert(*hashed_address, ArenaTrie::from_stream(*root, nodes.clone())?);
        }
        Ok(Self { state_trie, storage_tries })
    }

    /// The account under `hashed_address`, if any.
    pub fn account(&self, hashed_address: &[u8]) -> Result<Option<TrieAccount>, Error> {
        self.state_trie.get_rlp::<TrieAccount>(hashed_address)
    }

    /// The storage slot `hashed_slot` of `hashed_address`, if set.
    ///
    /// A witness may omit the storage trie of an absent account or of one
    /// whose authenticated storage root is empty; their slots are zero.  Any
    /// other missing trie is an unresolved storage root, never a zero.
    pub fn storage(
        &self,
        hashed_address: &B256,
        hashed_slot: &[u8],
    ) -> Result<Option<U256>, Error> {
        match self.storage_tries.get(hashed_address) {
            Some(trie) => trie.get_rlp::<U256>(hashed_slot),
            None => {
                let root = self
                    .account(hashed_address.as_slice())?
                    .map_or(EMPTY_ROOT_HASH, |account| account.storage_root);
                if root == EMPTY_ROOT_HASH {
                    Ok(None)
                } else {
                    Err(Error::NodeNotResolved(root))
                }
            }
        }
    }

    /// Apply the post-state diff (same semantics as `EthereumState::update`).
    pub fn update(&mut self, post_state: &HashedPostState) {
        let no_storage = HashedStorage::new(false);
        for (hashed_address, account) in post_state.accounts.iter() {
            match account {
                Some(account) => {
                    let state_storage =
                        post_state.storages.get(hashed_address).unwrap_or(&no_storage);
                    let storage_root =
                        self.storage_root_after_update(*hashed_address, state_storage);

                    if account.is_empty() && storage_root == EMPTY_ROOT_HASH {
                        self.state_trie.delete(hashed_address.as_slice()).unwrap();
                        self.storage_tries.remove(hashed_address);
                        continue;
                    }

                    let state_account = TrieAccount {
                        nonce: account.nonce,
                        balance: account.balance,
                        storage_root,
                        code_hash: account.get_bytecode_hash(),
                    };
                    self.state_trie.insert_rlp(hashed_address.as_slice(), state_account).unwrap();
                }
                None => {
                    self.state_trie.delete(hashed_address.as_slice()).unwrap();
                    self.storage_tries.remove(hashed_address);
                }
            }
        }
    }

    fn storage_root_after_update(
        &mut self,
        hashed_address: B256,
        state_storage: &HashedStorage,
    ) -> B256 {
        if state_storage.is_empty() {
            if let Some(storage_trie) = self.storage_tries.get_mut(&hashed_address) {
                return storage_trie.hash();
            }
            return self
                .state_trie
                .get_rlp::<TrieAccount>(hashed_address.as_slice())
                .unwrap()
                .map(|account| account.storage_root)
                .unwrap_or(EMPTY_ROOT_HASH);
        }

        let storage_trie = self.storage_tries.entry(hashed_address).or_default();
        if state_storage.wiped {
            storage_trie.clear();
        }
        for (key, value) in state_storage.storage.iter() {
            let key = key.as_slice();
            if value.is_zero() {
                storage_trie.delete(key).unwrap();
            } else {
                storage_trie.insert_rlp(key, *value).unwrap();
            }
        }
        storage_trie.hash()
    }

    /// The state root.
    pub fn state_root(&mut self) -> B256 {
        self.state_trie.hash()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EthereumState;
    use alloy_primitives::{keccak256, U256};
    use reth_trie::Nibbles;

    fn state_with(account: Option<(B256, TrieAccount)>) -> ArenaState {
        let mut state = ArenaState::default();
        if let Some((hashed_address, account)) = account {
            state.state_trie.insert_rlp(hashed_address.as_slice(), account).unwrap();
        }
        state
    }

    #[test]
    fn omitted_storage_for_absent_account_is_zero() {
        let state = state_with(None);
        let slot = keccak256(U256::from(7).to_be_bytes::<32>());
        assert_eq!(state.storage(&B256::repeat_byte(1), slot.as_slice()).unwrap(), None);
    }

    #[test]
    fn omitted_storage_with_authenticated_empty_root_is_zero() {
        let hashed_address = B256::repeat_byte(2);
        let state = state_with(Some((hashed_address, TrieAccount::default())));
        let slot = keccak256(U256::from(7).to_be_bytes::<32>());
        assert_eq!(state.storage(&hashed_address, slot.as_slice()).unwrap(), None);
    }

    #[test]
    fn omitted_non_empty_storage_is_rejected() {
        let hashed_address = B256::repeat_byte(3);
        let account = TrieAccount { storage_root: B256::repeat_byte(4), ..Default::default() };
        let state = state_with(Some((hashed_address, account)));
        let slot = keccak256(U256::from(7).to_be_bytes::<32>());
        assert!(state.storage(&hashed_address, slot.as_slice()).is_err());
    }

    fn key(i: u64) -> B256 {
        keccak256(i.to_be_bytes())
    }

    fn rng(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    fn oracle_trie(n: u64, seed: u64) -> MptNode {
        let mut trie = MptNode::default();
        let mut s = seed | 1;
        for i in 0..n {
            trie.insert_rlp(key(i).as_slice(), U256::from(rng(&mut s))).unwrap();
        }
        trie
    }

    fn arena_of(trie: &MptNode) -> ArenaTrie {
        ArenaTrie::from_stream(trie.hash(), witness_stream(trie)).unwrap()
    }

    #[test]
    fn stream_roundtrip_matches_oracle() {
        for &n in &[0u64, 1, 2, 3, 17, 300, 2000] {
            let oracle = oracle_trie(n, 7 + n);
            let mut arena = arena_of(&oracle);
            assert_eq!(arena.hash(), oracle.hash(), "n={n}");
            for i in 0..n + 50 {
                let k = key(i);
                assert_eq!(
                    arena.get(k.as_slice()).unwrap(),
                    oracle.get(k.as_slice()).unwrap(),
                    "n={n} key {i}"
                );
            }
        }
    }

    #[test]
    fn mutations_match_oracle() {
        let mut oracle = oracle_trie(400, 99);
        let mut arena = arena_of(&oracle);
        let mut s = 12345u64;
        for step in 0..3000u64 {
            let r = rng(&mut s);
            let i = r % 700; // hits existing (0..400) and fresh keys
            let k = key(i);
            match r % 5 {
                0 | 1 => {
                    let v = U256::from(rng(&mut s));
                    let a = arena.insert_rlp(k.as_slice(), v).unwrap();
                    let b = oracle.insert_rlp(k.as_slice(), v).unwrap();
                    assert_eq!(a, b, "insert step {step}");
                }
                2 | 3 => {
                    let a = arena.delete(k.as_slice()).unwrap();
                    let b = oracle.delete(k.as_slice()).unwrap();
                    assert_eq!(a, b, "delete step {step}");
                }
                _ => {
                    assert_eq!(arena.get(k.as_slice()).unwrap(), oracle.get(k.as_slice()).unwrap());
                }
            }
            if step % 97 == 0 {
                assert_eq!(arena.hash(), oracle.hash(), "root after step {step}");
            }
        }
        assert_eq!(arena.hash(), oracle.hash());
        assert_eq!(arena.is_empty(), oracle.is_empty());
    }

    /// Replace the child at `nibble` of the root branch (after descending any
    /// root extension) with an unresolved digest, like a partial witness.
    fn plant_digest(trie: &mut MptNode, nibble: usize) -> bool {
        let mut node = trie;
        loop {
            match node.data_mut() {
                MptNodeData::Extension(_, child) => node = child,
                MptNodeData::Branch(children) => {
                    return match &mut children[nibble] {
                        Some(child) => {
                            let h = child.hash();
                            *child.data_mut() = MptNodeData::Digest(h);
                            true
                        }
                        None => false,
                    }
                }
                _ => return false,
            }
        }
    }

    #[test]
    fn unresolved_subtrees_match_oracle() {
        let mut oracle = oracle_trie(600, 5);
        let full_root = oracle.hash();
        assert!(plant_digest(&mut oracle, 3));
        assert!(plant_digest(&mut oracle, 11));
        assert_eq!(oracle.hash(), full_root, "digest planting keeps the root");
        let mut arena = arena_of(&oracle);
        assert_eq!(arena.hash(), full_root);
        let mut resolved = 0;
        let mut unresolved = 0;
        for i in 0..600u64 {
            let k = key(i);
            match (arena.get(k.as_slice()), oracle.get(k.as_slice())) {
                (Ok(a), Ok(b)) => {
                    assert_eq!(a, b);
                    resolved += 1;
                }
                (Err(Error::NodeNotResolved(a)), Err(Error::NodeNotResolved(b))) => {
                    assert_eq!(a, b);
                    unresolved += 1;
                }
                (a, b) => panic!("key {i}: {a:?} vs {b:?}"),
            }
        }
        assert!(resolved > 0 && unresolved > 0, "{resolved} {unresolved}");
        for i in 0..600u64 {
            let k = key(i);
            if arena.get(k.as_slice()).is_ok() {
                let v = U256::from(i * 31 + 7);
                arena.insert_rlp(k.as_slice(), v).unwrap();
                oracle.insert_rlp(k.as_slice(), v).unwrap();
            }
        }
        assert_eq!(arena.hash(), oracle.hash());
    }

    /// Replaces hashed children all over `node` by their digests, each with probability
    /// `one_in`⁻¹, as a witness that holds only some paths does; returns how many.
    fn plant_digests(node: &mut MptNode, one_in: u64, s: &mut u64) -> usize {
        let mut planted = 0;
        let mut visit = |child: &mut MptNode, s: &mut u64| {
            if is_hashed(child) && !child.is_digest() && rng(s) % one_in == 0 {
                let h = child.hash();
                *child.data_mut() = MptNodeData::Digest(h);
                1
            } else {
                plant_digests(child, one_in, s)
            }
        };
        match node.data_mut() {
            MptNodeData::Branch(children) => {
                for child in children.iter_mut().flatten() {
                    planted += visit(child, s);
                }
            }
            MptNodeData::Extension(_, child) => planted += visit(child, s),
            _ => {}
        }
        planted
    }

    /// Inserts and deletes on `full` and on the arena trie built from the witness stream
    /// of `partial`, which is `full` with some subtrees replaced by their digests; a key
    /// whose path the witness does not resolve is skipped.  Every root the arena trie
    /// gives is the root of `full`.  Returns how many root checks gave a root, how many
    /// were refused, and how many gave a root after a refused one.
    fn mutate_partial(
        mut full: MptNode,
        partial: &MptNode,
        keys: &[Vec<u8>],
        s: &mut u64,
        tag: &str,
    ) -> [usize; 3] {
        let mut arena = arena_of(partial);
        assert_eq!(arena.hash(), full.hash(), "{tag}: root of the witness");
        let mut counts = [0; 3];
        let mut refused = false;
        for step in 0..600u64 {
            let k = &keys[(rng(s) % keys.len() as u64) as usize];
            match arena.get(k) {
                Ok(value) => assert_eq!(value, full.get(k).unwrap(), "{tag}: get at step {step}"),
                Err(_) => continue,
            }
            if rng(s) % 3 == 0 {
                assert_eq!(arena.delete(k).unwrap(), full.delete(k).unwrap(), "{tag}: step {step}");
            } else {
                let v = match rng(s) % 4 {
                    0 => vec![(rng(s) % 127) as u8 + 1],
                    1 => rng(s).to_be_bytes()[..3].to_vec(),
                    _ => key(rng(s)).to_vec(),
                };
                assert_eq!(
                    arena.insert(k, v.clone()).unwrap(),
                    full.insert(k, v).unwrap(),
                    "{tag}: step {step}"
                );
            }
            if step % 7 == 0 || step == 599 {
                match arena.try_hash() {
                    Ok(root) => {
                        assert_eq!(root, full.hash(), "{tag}: root after step {step}");
                        counts[0] += 1;
                        counts[2] += refused as usize;
                        refused = false;
                    }
                    Err(Error::NodeNotResolved(_)) => {
                        counts[1] += 1;
                        refused = true;
                    }
                    Err(e) => panic!("{tag}: root after step {step}: {e:?}"),
                }
            }
        }
        counts
    }

    /// Witnesses with digests at random depths, so that a branch keeps runs of digest
    /// children next to resolved, inline and absent ones: hashed 32-byte keys, and short
    /// keys with short values, whose nodes are referenced in line.  The reference trie
    /// holds every node, so a deletion next to a hidden node is compared with what the
    /// whole trie gives: the arena trie returns that root or refuses.
    #[test]
    fn partial_witness_mutations_match_oracle() {
        let mut planted = 0;
        let mut counts = [0; 3];
        let mut add = |c: [usize; 3]| (0..3).for_each(|i| counts[i] += c[i]);
        for seed in 1..=40u64 {
            let mut s = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
            let n = [3u64, 20, 150, 700][(seed % 4) as usize];
            let mut keys: Vec<Vec<u8>> = (0..n + n / 2).map(|i| key(i).to_vec()).collect();
            let mut full = MptNode::default();
            for k in &keys[..n as usize] {
                full.insert_rlp(k, U256::from(rng(&mut s))).unwrap();
            }
            let mut partial = full.clone();
            planted += plant_digests(&mut partial, 2 + seed % 5, &mut s);
            add(mutate_partial(
                full,
                &partial,
                &keys,
                &mut s,
                &format!("hashed keys, seed {seed}"),
            ));

            keys.clear();
            let len = if n > 150 { 3 } else { 2 };
            for _ in 0..n {
                keys.push(rng(&mut s).to_be_bytes()[..len].to_vec());
            }
            let mut full = MptNode::default();
            for k in &keys[..(2 * n as usize / 3).max(1)] {
                let v = if rng(&mut s) % 2 == 0 { vec![7u8] } else { key(rng(&mut s)).to_vec() };
                full.insert(k, v).unwrap();
            }
            let mut partial = full.clone();
            planted += plant_digests(&mut partial, 2 + seed % 5, &mut s);
            add(mutate_partial(full, &partial, &keys, &mut s, &format!("short keys, seed {seed}")));
        }
        assert!(planted > 1000, "{planted}");
        assert!(counts[0] > 1000 && counts[1] > 100 && counts[2] > 5, "{counts:?}");
    }

    /// The first key `key(i)`, `i >= from`, whose first nibble is `nibble`.
    fn key_at(nibble: u8, from: u64) -> B256 {
        (from..).map(key).find(|k| k[0] >> 4 == nibble).unwrap()
    }

    /// A trie of `keys` with 26-byte values, so that every leaf is referenced by digest.
    fn trie_of(keys: &[B256]) -> MptNode {
        let mut trie = MptNode::default();
        for k in keys {
            trie.insert_rlp(k.as_slice(), U256::from(1u64) << 200).unwrap();
        }
        trie
    }

    /// A root branch with children at nibbles 2 and 9 loses the one at 2.  What the
    /// branch becomes depends on the kind of the child at 9, a leaf or a branch, so a
    /// witness that gives only its digest is refused for both; with the child in the
    /// witness the root is that of the trie without the key.
    #[test]
    fn collapse_onto_an_unresolved_child_is_refused() {
        let a = key_at(2, 0);
        let b = key_at(9, 0);
        let b2 = key_at(9, 1 + (0..).find(|i| key(*i) == b).unwrap());
        for kept in [vec![b], vec![b, b2]] {
            let mut keys = kept.clone();
            keys.push(a);
            let full = trie_of(&keys);

            let mut arena = arena_of(&full);
            assert!(arena.delete(a.as_slice()).unwrap());
            assert_eq!(arena.try_hash().unwrap(), trie_of(&kept).hash());

            let mut partial = full.clone();
            assert!(plant_digest(&mut partial, 9));
            let mut arena = arena_of(&partial);
            assert!(arena.delete(a.as_slice()).unwrap());
            assert!(matches!(arena.try_hash(), Err(Error::NodeNotResolved(_))), "{}", kept.len());
        }
    }

    /// A branch that a deletion leaves with one unresolved child and that an insertion
    /// then gives a second child has the root of the whole trie after both updates, in
    /// either order of the two, in the arena trie and in the reference trie.
    #[test]
    fn an_insertion_settles_a_collapsed_branch() {
        let (a, b, c) = (key_at(2, 0), key_at(9, 0), key_at(12, 0));
        let expected = trie_of(&[b, c]).hash();
        let mut partial = trie_of(&[a, b]);
        assert!(plant_digest(&mut partial, 9));
        let value = U256::from(1u64) << 200;
        for delete_first in [true, false] {
            let mut arena = arena_of(&partial);
            let mut reference = partial.clone();
            if delete_first {
                assert!(arena.delete(a.as_slice()).unwrap());
                assert!(reference.delete(a.as_slice()).unwrap());
                assert!(arena.try_hash().is_err());
            }
            assert!(arena.insert_rlp(c.as_slice(), value).unwrap());
            assert!(reference.insert_rlp(c.as_slice(), value).unwrap());
            if !delete_first {
                assert!(arena.delete(a.as_slice()).unwrap());
                assert!(reference.delete(a.as_slice()).unwrap());
            }
            assert_eq!(arena.try_hash().unwrap(), expected, "delete first: {delete_first}");
            assert_eq!(reference.hash(), expected, "delete first: {delete_first}");
        }
    }

    #[test]
    fn tampered_node_is_rejected() {
        let oracle = oracle_trie(50, 3);
        let mut stream = witness_stream(&oracle).to_vec();
        stream[ENTRY_HEAD + 20] ^= 1;
        assert!(matches!(
            ArenaTrie::from_stream(oracle.hash(), Bytes::from(stream.clone())),
            Err(Error::WitnessNodeMismatch(_))
        ));
        assert!(ArenaTrie::from_stream(B256::ZERO, witness_stream(&oracle)).is_err());
    }

    /// The trie of a single node `rlp` with the mask `resolved`, its root the hash of `rlp`,
    /// followed by the streams of other nodes.
    fn single(rlp: &[u8], resolved: u32, after: &[u8]) -> Result<ArenaTrie, Error> {
        let mut stream = (rlp.len() as u32 | resolved << 16).to_le_bytes().to_vec();
        stream.extend_from_slice(rlp);
        stream.resize(stream.len().next_multiple_of(4), 0);
        stream.extend_from_slice(after);
        ArenaTrie::from_stream(keccak(rlp).into(), stream.into())
    }

    /// A branch from its sixteen child items and its value item.
    fn branch(children: &[Vec<u8>], value: &[u8]) -> Vec<u8> {
        let mut out = vec![];
        let payload: Vec<u8> = children.iter().flatten().copied().chain(value.to_vec()).collect();
        put_header(alloy_rlp::EMPTY_LIST_CODE, payload.len(), &mut out);
        out.extend_from_slice(&payload);
        out
    }

    /// Nodes whose hash is the root but that are not in the one form a trie has, and streams
    /// whose entries do not fit the nodes, are refused.
    #[test]
    fn nodes_of_another_form_are_refused() {
        let absent = vec![0x80u8];
        let mut digest = vec![0xa0u8];
        digest.extend_from_slice(&[7; 32]);
        let mut children = vec![absent.clone(); 16];
        children[3] = digest.clone();
        children[9] = digest.clone();
        let good = branch(&children, &[0x80]);
        assert!(single(&good, 0, &[]).is_ok());

        let mut trailing = good.clone();
        trailing.push(0);
        assert!(single(&trailing, 0, &[]).is_err(), "a byte after the list");
        assert!(single(&branch(&children, &[0x05]), 0, &[]).is_err(), "a value in a branch");
        assert!(single(&branch(&children[..15], &[0x80]), 0, &[]).is_err(), "fifteen children");
        let mut more = children.clone();
        more.push(absent.clone());
        assert!(single(&branch(&more, &[0x80]), 0, &[]).is_err(), "seventeen children");
        let mut long_header = vec![0xf9, 0, good.len() as u8 - 2];
        long_header.extend_from_slice(&good[2..]);
        assert!(single(&long_header, 0, &[]).is_err(), "a list header with a leading zero");
        let mut short_digest = children.clone();
        short_digest[5] = vec![0x82, 1, 2];
        assert!(single(&branch(&short_digest, &[0x80]), 0, &[]).is_err(), "a child of two bytes");

        assert!(single(&good, 0, &[0; 4]).is_err(), "an entry that no node references");
        assert!(single(&good, 1 << 3, &[]).is_err(), "a child entry that is missing");
        assert!(single(&good, 1 << 4, &[]).is_err(), "an entry for an absent child");
        assert!(single(&good[..good.len() - 1], 0, &[]).is_err(), "a list past its end");

        let leaf = |path: &[u8], value: &[u8]| {
            let mut out = vec![];
            put_header(alloy_rlp::EMPTY_LIST_CODE, path.len() + value.len(), &mut out);
            out.extend_from_slice(path);
            out.extend_from_slice(value);
            out
        };
        assert!(single(&leaf(&[0x35], &[0x07]), 0, &[]).is_ok());
        assert!(single(&leaf(&[0x81, 0x35], &[0x07]), 0, &[]).is_err(), "a byte with a header");
        assert!(single(&leaf(&[0x35], &[0xc1, 0x07]), 0, &[]).is_err(), "a list for a value");
        assert!(single(&leaf(&[0x80], &[0x07]), 0, &[]).is_err(), "an empty path");
        assert!(single(&leaf(&[0x15], &[0x80]), 0, &[]).is_err(), "an extension to nothing");
        assert!(single(&leaf(&[0x15], &digest), 0, &[]).is_ok());
    }

    #[test]
    fn state_update_matches_oracle() {
        use reth_primitives_traits::Account;
        let mut s = 777u64;
        let mut eager = EthereumState::default();
        for i in 0..120u64 {
            let addr = key(i);
            let mut storage = MptNode::default();
            for j in 0..(i % 9) {
                storage
                    .insert_rlp(key(1000 + i * 10 + j).as_slice(), U256::from(rng(&mut s)))
                    .unwrap();
            }
            let account = TrieAccount {
                nonce: i,
                balance: U256::from(rng(&mut s)),
                storage_root: storage.hash(),
                code_hash: key(5000 + i),
            };
            eager.state_trie.insert_rlp(addr.as_slice(), account).unwrap();
            eager.storage_tries.insert(addr, storage);
        }
        let witness = eager.to_witness_state();
        let mut arena = ArenaState::from_witness(&witness).unwrap();
        assert_eq!(arena.state_root(), eager.state_root());

        let mut post = HashedPostState::default();
        for i in 0..120u64 {
            let addr = key(i);
            match i % 4 {
                0 => {
                    post.accounts.insert(addr, None);
                }
                1 => {
                    post.accounts.insert(
                        addr,
                        Some(Account {
                            nonce: i + 1,
                            balance: U256::from(rng(&mut s)),
                            bytecode_hash: Some(key(5000 + i)),
                        }),
                    );
                    let mut hs = HashedStorage::new(false);
                    for j in 0..6u64 {
                        let v = if j % 2 == 0 { U256::ZERO } else { U256::from(rng(&mut s)) };
                        hs.storage.insert(key(1000 + i * 10 + j), v);
                    }
                    post.storages.insert(addr, hs);
                }
                2 => {
                    post.accounts.insert(
                        addr,
                        Some(Account { nonce: 0, balance: U256::ZERO, bytecode_hash: None }),
                    );
                    post.storages.insert(addr, HashedStorage::new(true));
                }
                _ => {
                    post.accounts.insert(
                        key(9000 + i),
                        Some(Account { nonce: 1, balance: U256::from(5), bytecode_hash: None }),
                    );
                }
            }
        }
        eager.update(&post);
        arena.update(&post);
        assert_eq!(arena.state_root(), eager.state_root());
        let _ = Nibbles::default();
    }
}
