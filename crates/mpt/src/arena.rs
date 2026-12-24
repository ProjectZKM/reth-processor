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
use alloy_rlp::Encodable;
use core::mem;
use reth_trie::{HashedPostState, HashedStorage, TrieAccount, EMPTY_ROOT_HASH};
use serde::{Deserialize, Serialize};

use super::mpt::{
    keccak, lcp, prefix_nibs, to_encoded_path, Error, MptNode, MptNodeData, MptNodeReference,
    RlpBytes, EMPTY_ROOT,
};

/// Stream tag: the referenced node is not part of the witness (stays a digest).
/// The RLP prefix of a 32-byte string: how a trie node references a child
/// that lives outside it.
const DIGEST_STRING_CODE: u8 = alloy_rlp::EMPTY_STRING_CODE + 32;

const TAG_DIGEST: u8 = 0;
/// Stream tag: a node follows as `varint(len) || rlp`.
const TAG_NODE: u8 = 1;

/// The state tries in witness form: for the state trie and every storage
/// trie, the root hash and a preorder stream of raw RLP nodes.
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
                // SAFETY: the guest leaks its input buffer (bin/guest/src/main.rs),
                // so every slice of it lives as long as the program.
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

fn put_varint(out: &mut Vec<u8>, mut v: usize) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn is_hashed(node: &MptNode) -> bool {
    matches!(node.reference(), MptNodeReference::Digest(_))
}

/// Emit `node` (which its parent references by digest, or the root) and,
/// recursively, every digest-referenced descendant, in preorder.  Children
/// inlined in their parent's RLP need no entry: an inline node cannot carry a
/// digest child, so its whole subtree is inside the parent's bytes.
fn emit_node(node: &MptNode, out: &mut Vec<u8>) {
    match node.as_data() {
        MptNodeData::Digest(_) => out.push(TAG_DIGEST),
        _ => {
            let rlp = node.to_rlp();
            out.push(TAG_NODE);
            put_varint(out, rlp.len());
            out.extend_from_slice(&rlp);
            emit_children(node, out);
        }
    }
}

fn emit_children(node: &MptNode, out: &mut Vec<u8>) {
    match node.as_data() {
        MptNodeData::Branch(children) => {
            for child in children.iter().flatten() {
                if is_hashed(child) {
                    emit_node(child, out);
                } else {
                    emit_children(child, out);
                }
            }
        }
        MptNodeData::Extension(_, child) => {
            if is_hashed(child) {
                emit_node(child, out);
            } else {
                emit_children(child, out);
            }
        }
        _ => {}
    }
}

/// The preorder node stream of a trie rooted at `root`.
pub fn witness_stream(root: &MptNode) -> Bytes {
    let mut out = Vec::new();
    emit_node(root, &mut out);
    out.into()
}

// ---------------------------------------------------------------------------
// Guest side: arena trie
// ---------------------------------------------------------------------------

type NodeId = u32;
const NONE: NodeId = u32::MAX;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Node {
    Null,
    /// Compact-encoded path (as in the RLP) and the value, both slices of
    /// the witness stream for a node read from it.
    Leaf(Bytes, Bytes),
    /// Compact-encoded path and the child.
    Extension(Bytes, NodeId),
    Branch([NodeId; 16]),
    Digest(B256),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Ref {
    /// Encodings shorter than 32 bytes are inlined by the parent.
    Bytes(Vec<u8>),
    Digest(B256),
}

impl Ref {
    fn length(&self) -> usize {
        match self {
            Ref::Bytes(b) => b.len(),
            Ref::Digest(_) => 33,
        }
    }
}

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
    if bytes.len() != 1 || bytes[0] >= alloy_rlp::EMPTY_STRING_CODE {
        put_header(alloy_rlp::EMPTY_STRING_CODE, bytes.len(), out);
    }
    out.put(bytes);
}

/// A child slot whose top bit is set holds no node: the low bits are the
/// byte offset, in `ArenaTrie::stream`, of the 32-byte digest the parent's
/// RLP references (a sibling outside the witness).  The witness carries far
/// more such digests than nodes (a reth block: ~160 K digests against ~20 K
/// nodes), and materialising each as a node cost two arena pushes and a
/// reallocation or two per trie.
const DIGEST_BIT: NodeId = 1 << 31;

/// A Merkle Patricia trie whose nodes live in one arena.
#[derive(Debug, Clone)]
pub struct ArenaTrie {
    nodes: Vec<Node>,
    /// Cached reference of each node; `None` after a mutation on its path.
    refs: Vec<Option<Ref>>,
    root: NodeId,
    /// The witness stream the digest slots point into (empty for a trie
    /// built by insertion).
    stream: Bytes,
    /// Branches that a deletion left with a single child the witness does
    /// not resolve.  Whether such a branch becomes an extension to the child
    /// or merges into it depends on the child's kind, which a digest does
    /// not tell, so the branch stays as it is: a later insertion may give it
    /// a second child, and [`Self::try_hash`] refuses the trie otherwise.
    unsettled: Vec<NodeId>,
}

impl Default for ArenaTrie {
    fn default() -> Self {
        Self {
            nodes: vec![Node::Null],
            refs: vec![None],
            root: 0,
            stream: Bytes::new(),
            unsettled: Vec::new(),
        }
    }
}

struct Stream<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Stream<'a> {
    #[inline]
    fn peek(&self) -> Option<u8> {
        self.buf.get(self.pos).copied()
    }
    fn byte(&mut self) -> Result<u8, Error> {
        let b = *self.buf.get(self.pos).ok_or(Error::WitnessFormat("truncated stream"))?;
        self.pos += 1;
        Ok(b)
    }
    fn varint(&mut self) -> Result<usize, Error> {
        let mut v = 0usize;
        let mut shift = 0;
        loop {
            let b = self.byte()?;
            v |= ((b & 0x7f) as usize) << shift;
            if b & 0x80 == 0 {
                return Ok(v);
            }
            shift += 7;
            if shift > 28 {
                return Err(Error::WitnessFormat("varint too long"));
            }
        }
    }
    fn node(&mut self) -> Result<&'a [u8], Error> {
        let len = self.varint()?;
        let bytes =
            self.buf.get(self.pos..self.pos + len).ok_or(Error::WitnessFormat("truncated node"))?;
        self.pos += len;
        Ok(bytes)
    }
}

/// Split one RLP item off the front of `buf`: (header, payload, whole item).
#[inline]
fn take_item<'a>(
    buf: &mut &'a [u8],
) -> Result<(alloy_rlp::Header, &'a [u8], &'a [u8]), alloy_rlp::Error> {
    // Fast paths.  Nearly every item inside a witness trie node is either an
    // absent child (`0x80`) or a 32-byte digest (`0xa0 ..`), and there are
    // ~200 K of them per reth block: the generic header decoder's bounds
    // checks and length arithmetic are most of what the witness load spends.
    match buf.first() {
        Some(&alloy_rlp::EMPTY_STRING_CODE) => {
            let (whole, rest) = buf.split_at(1);
            *buf = rest;
            return Ok((alloy_rlp::Header { list: false, payload_length: 0 }, &whole[1..], whole));
        }
        Some(&DIGEST_STRING_CODE) if buf.len() >= 33 => {
            let (whole, rest) = buf.split_at(33);
            *buf = rest;
            return Ok((alloy_rlp::Header { list: false, payload_length: 32 }, &whole[1..], whole));
        }
        _ => {}
    }
    let start = *buf;
    let header = alloy_rlp::Header::decode(buf)?;
    let payload = buf.get(..header.payload_length).ok_or(alloy_rlp::Error::InputTooShort)?;
    *buf = &buf[header.payload_length..];
    let whole = &start[..start.len() - buf.len()];
    Ok((header, payload, whole))
}

impl ArenaTrie {
    /// Build the trie from its root hash and preorder node stream, checking
    /// every node's keccak against the digest that references it.
    pub fn from_stream(root: B256, stream: Bytes) -> Result<Self, Error> {
        // Real nodes only: a witnessed node is a few hundred bytes on average
        // (branches dominate), so this never reallocates.
        let cap = stream.len() / 96 + 8;
        let mut trie = ArenaTrie {
            nodes: Vec::with_capacity(cap),
            refs: Vec::with_capacity(cap),
            root: NONE,
            stream: stream.clone(),
            unsettled: Vec::new(),
        };
        let mut s = Stream { buf: &stream, pos: 0 };
        let id = trie.build(&mut s, root, None)?;
        if s.pos != stream.len() {
            return Err(Error::WitnessFormat("trailing bytes"));
        }
        trie.root = id;
        Ok(trie)
    }

    #[inline]
    fn is_digest(id: NodeId) -> bool {
        id != NONE && id & DIGEST_BIT != 0
    }

    /// The digest a digest slot references.
    #[inline]
    fn digest_at(&self, id: NodeId) -> B256 {
        let off = (id & !DIGEST_BIT) as usize;
        B256::from_slice(&self.stream[off..off + 32])
    }

    #[inline]
    fn push(&mut self, node: Node, r: Option<Ref>) -> NodeId {
        let id = self.nodes.len() as NodeId;
        self.nodes.push(node);
        self.refs.push(r);
        id
    }

    /// Next stream entry, which the parent references by `expected`.  A
    /// digest entry becomes `slot` when the parent offers one (the offset of
    /// the digest in its own RLP), else a `Node::Digest` (the root).
    fn build(
        &mut self,
        s: &mut Stream<'_>,
        expected: B256,
        slot: Option<NodeId>,
    ) -> Result<NodeId, Error> {
        match s.byte()? {
            TAG_DIGEST => Ok(match slot {
                Some(id) => id,
                None => self.push(Node::Digest(expected), Some(Ref::Digest(expected))),
            }),
            TAG_NODE => {
                let bytes = s.node()?;
                if !eq32(&keccak(bytes), &expected.0) {
                    return Err(Error::WitnessNodeMismatch(expected));
                }
                let r = if bytes.len() < 32 {
                    Ref::Bytes(bytes.to_vec())
                } else {
                    Ref::Digest(expected)
                };
                let mut buf = bytes;
                let (header, payload, _) = take_item(&mut buf)?;
                if !buf.is_empty() {
                    return Err(Error::WitnessFormat("node has trailing bytes"));
                }
                self.decode_item(header, payload, r, s)
            }
            _ => Err(Error::WitnessFormat("bad tag")),
        }
    }

    /// A child item inside a node's RLP: absent, a digest (whose node is the
    /// next stream entry), or an inline node.
    fn child(
        &mut self,
        header: alloy_rlp::Header,
        payload: &[u8],
        whole: &[u8],
        s: &mut Stream<'_>,
    ) -> Result<NodeId, Error> {
        if header.list {
            return self.decode_item(header, payload, Ref::Bytes(whole.to_vec()), s);
        }
        match payload.len() {
            0 => Ok(NONE),
            32 => {
                // Where this digest sits in the stream, for a digest slot.
                let off = payload.as_ptr() as usize - self.stream.as_ptr() as usize;
                self.build(s, B256::from_slice(payload), Some(DIGEST_BIT | off as NodeId))
            }
            _ => Err(alloy_rlp::Error::UnexpectedLength.into()),
        }
    }

    /// A child item already split off its node: absent and digest-of-digest
    /// children are resolved without a call, the rest through `child`.
    #[inline]
    fn common_child(
        &mut self,
        header: alloy_rlp::Header,
        payload: &[u8],
        whole: &[u8],
        s: &mut Stream<'_>,
    ) -> Result<NodeId, Error> {
        if !header.list {
            if payload.is_empty() {
                return Ok(NONE);
            }
            if payload.len() == 32 && s.peek() == Some(TAG_DIGEST) {
                s.pos += 1;
                let off = payload.as_ptr() as usize - self.stream.as_ptr() as usize;
                return Ok(DIGEST_BIT | off as NodeId);
            }
        }
        self.child(header, payload, whole, s)
    }

    /// Decode one node item into the arena.
    ///
    /// In the loop over the children of a branch the cursors of the node and of
    /// the stream are locals; they go back to `rest` and `s` only around the call
    /// for a child of another shape than absent or digest.
    ///
    /// The 16 child slots of a branch start uninitialized: the first two are
    /// written before the loop and every pass of the loop writes its slot or
    /// returns the error, so all 16 are written where they are read.  Filling
    /// them with `NONE` first was a `memset` call per branch.
    fn decode_item(
        &mut self,
        header: alloy_rlp::Header,
        payload: &[u8],
        r: Ref,
        s: &mut Stream<'_>,
    ) -> Result<NodeId, Error> {
        if !header.list {
            return match payload.len() {
                0 => Ok(self.push(Node::Null, Some(r))),
                _ => Err(alloy_rlp::Error::UnexpectedString.into()),
            };
        }
        // ONE pass.  A node is either 2 items (leaf or extension) or 17 (a
        // branch), and the first two tell them apart: a second item that does
        // not end the payload means a branch.  Counting the items first, as
        // this did, parsed every node twice.
        let mut rest = payload;
        let (h0, p0, w0) = take_item(&mut rest)?;
        let (h1, p1, w1) = take_item(&mut rest)?;
        if rest.is_empty() {
            // Item 0 is the compact-encoded path; its high nibble says whether
            // item 1 is a value (leaf) or a child (extension).
            if h0.list || p0.is_empty() {
                return Err(alloy_rlp::Error::UnexpectedList.into());
            }
            return if p0[0] & 0x20 == 0 {
                let child = self.child(h1, p1, w1, s)?;
                if child == NONE {
                    return Err(Error::WitnessFormat("extension without child"));
                }
                let prefix = self.stream.slice_ref(p0);
                Ok(self.push(Node::Extension(prefix, child), Some(r)))
            } else {
                if h1.list {
                    return Err(alloy_rlp::Error::UnexpectedList.into());
                }
                let (prefix, value) = (self.stream.slice_ref(p0), self.stream.slice_ref(p1));
                Ok(self.push(Node::Leaf(prefix, value), Some(r)))
            };
        }
        // A branch: 16 children then an empty value.  The children are walked
        // in order because `child` may consume the next stream entry.  The
        // two common children, absent (`0x80`) and a digest (`0xa0 ..`) whose
        // stream entry is itself a digest, are handled here without the
        // generic item split and the two calls behind it: they are ~95% of
        // the ~160 K branch children of a reth block.
        let mut children = [const { mem::MaybeUninit::<NodeId>::uninit() }; 16];
        children[0].write(self.common_child(h0, p0, w0, s)?);
        children[1].write(self.common_child(h1, p1, w1, s)?);
        let base = self.stream.as_ptr() as usize;
        let tags = s.buf;
        let mut pos = s.pos;
        let mut items = rest;
        for slot in children[2..].iter_mut() {
            match items.first() {
                Some(&alloy_rlp::EMPTY_STRING_CODE) => {
                    slot.write(NONE);
                    items = &items[1..];
                }
                Some(&DIGEST_STRING_CODE)
                    if items.len() >= 33 && tags.get(pos) == Some(&TAG_DIGEST) =>
                {
                    pos += 1;
                    let off = items.as_ptr() as usize + 1 - base;
                    slot.write(DIGEST_BIT | off as NodeId);
                    items = &items[33..];
                }
                _ => {
                    s.pos = pos;
                    let (h, item, whole) = take_item(&mut items)?;
                    slot.write(self.child(h, item, whole, s)?);
                    pos = s.pos;
                }
            }
        }
        s.pos = pos;
        rest = items;
        let (h, value, _) = take_item(&mut rest)?;
        if h.list || !value.is_empty() {
            return Err(Error::WitnessFormat("branch node with value"));
        }
        if !rest.is_empty() {
            return Err(alloy_rlp::Error::UnexpectedLength.into());
        }
        let children = unsafe { children.map(|child| child.assume_init()) };
        Ok(self.push(Node::Branch(children), Some(r)))
    }

    // -- reads ---------------------------------------------------------------

    /// The value stored under `key`, if any.
    pub fn get(&self, key: &[u8]) -> Result<Option<&[u8]>, Error> {
        let (nibs, n) = nibbles(key);
        self.get_internal(self.root, &nibs[..n])
    }

    /// The RLP-decoded value stored under `key`, if any.
    pub fn get_rlp<T: alloy_rlp::Decodable>(&self, key: &[u8]) -> Result<Option<T>, Error> {
        match self.get(key)? {
            Some(mut bytes) => Ok(Some(T::decode(&mut bytes)?)),
            None => Ok(None),
        }
    }

    fn get_internal(&self, id: NodeId, key_nibs: &[u8]) -> Result<Option<&[u8]>, Error> {
        if Self::is_digest(id) {
            return Err(Error::NodeNotResolved(self.digest_at(id)));
        }
        match &self.nodes[id as usize] {
            Node::Null => Ok(None),
            Node::Branch(children) => match key_nibs.split_first() {
                Some((i, tail)) => match children[*i as usize] {
                    NONE => Ok(None),
                    child => self.get_internal(child, tail),
                },
                None => Ok(None),
            },
            Node::Leaf(prefix, value) => {
                if strip_prefix_nibs(key_nibs, prefix) == Some(&[][..]) {
                    Ok(Some(&value[..]))
                } else {
                    Ok(None)
                }
            }
            Node::Extension(prefix, child) => match strip_prefix_nibs(key_nibs, prefix) {
                Some(tail) => self.get_internal(*child, tail),
                None => Ok(None),
            },
            Node::Digest(digest) => Err(Error::NodeNotResolved(*digest)),
        }
    }

    /// Whether the trie holds no key.
    pub fn is_empty(&self) -> bool {
        matches!(self.nodes[self.root as usize], Node::Null)
    }

    /// Remove every key.
    pub fn clear(&mut self) {
        self.nodes[self.root as usize] = Node::Null;
        self.refs[self.root as usize] = None;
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
            if let Node::Branch(children) = &self.nodes[*id as usize] {
                let mut present = children.iter().filter(|child| **child != NONE);
                if let (Some(child), None) = (present.next(), present.next()) {
                    let digest =
                        if Self::is_digest(*child) { self.digest_at(*child) } else { B256::ZERO };
                    return Err(Error::NodeNotResolved(digest));
                }
            }
        }
        self.unsettled.clear();
        Ok(match self.nodes[self.root as usize] {
            Node::Null => EMPTY_ROOT,
            _ => match self.reference(self.root) {
                Ref::Digest(d) => d,
                Ref::Bytes(b) => keccak(b).into(),
            },
        })
    }

    fn reference(&mut self, id: NodeId) -> Ref {
        if Self::is_digest(id) {
            return Ref::Digest(self.digest_at(id));
        }
        self.ensure_reference(id);
        self.refs[id as usize].clone().expect("the reference is cached")
    }

    /// Caches the reference of the node `id` (not a digest slot).
    fn ensure_reference(&mut self, id: NodeId) {
        if self.refs[id as usize].is_some() {
            return;
        }
        let r = match &self.nodes[id as usize] {
            Node::Null => Ref::Bytes(vec![alloy_rlp::EMPTY_STRING_CODE]),
            Node::Digest(d) => Ref::Digest(*d),
            _ => self.node_reference(id),
        };
        self.refs[id as usize] = Some(r);
    }

    fn reference_length(&mut self, id: NodeId) -> usize {
        if Self::is_digest(id) {
            return 33;
        }
        self.ensure_reference(id);
        self.refs[id as usize].as_ref().expect("the reference is cached").length()
    }

    /// The reference of the leaf, extension or branch `id`: its RLP when that
    /// is shorter than 32 bytes, else the digest of its RLP.
    fn node_reference(&mut self, id: NodeId) -> Ref {
        let payload = self.payload_length(id);
        let total = header_length(payload) + payload;
        if total >= 32 && total <= DIRECT_HASH_LEN {
            return Ref::Digest(self.hash_node(id, payload, total).into());
        }
        let mut out = Vec::with_capacity(total);
        self.write_node(id, payload, &mut out);
        if total < 32 {
            Ref::Bytes(out)
        } else {
            Ref::Digest(keccak(&out).into())
        }
    }

    /// Keccak-256 of the RLP of the node `id`, of `total <= DIRECT_HASH_LEN`
    /// bytes, written straight into the sponge words of the keccak
    /// precompile.
    ///
    /// The state-root pass re-hashes ~6 K branches per reth block, and most
    /// of their bytes are the digests of unchanged children: they were
    /// written to a buffer eight unaligned words at a time, and the buffer
    /// was then copied into the sponge layout.
    #[cfg(target_os = "zkvm")]
    fn hash_node(&self, id: NodeId, payload: usize, _total: usize) -> [u8; 32] {
        use zkm_lib::keccak256::Keccak256Writer;
        let mut words =
            [mem::MaybeUninit::<u32>::uninit(); Keccak256Writer::words_for(DIRECT_HASH_LEN)];
        let mut writer = Keccak256Writer::new(&mut words);
        self.write_node(id, payload, &mut writer);
        writer.finalize()
    }

    /// Keccak-256 of the RLP of the node `id`, of `total` bytes.
    #[cfg(not(target_os = "zkvm"))]
    fn hash_node(&self, id: NodeId, payload: usize, total: usize) -> [u8; 32] {
        let mut out = Vec::with_capacity(total);
        self.write_node(id, payload, &mut out);
        keccak(&out)
    }

    /// Length of the RLP payload of the leaf, extension or branch `id`.  The
    /// references of its children are cached on return.
    fn payload_length(&mut self, id: NodeId) -> usize {
        match &self.nodes[id as usize] {
            Node::Leaf(prefix, value) => prefix[..].length() + value[..].length(),
            Node::Extension(prefix, child) => {
                let (prefix_len, child) = (prefix[..].length(), *child);
                prefix_len + self.reference_length(child)
            }
            Node::Branch(children) => {
                let children = *children;
                let mut payload = 1;
                for child in children.iter() {
                    payload += if *child == NONE { 1 } else { self.reference_length(*child) };
                }
                payload
            }
            Node::Null | Node::Digest(_) => unreachable!("the node has no payload"),
        }
    }

    /// Writes the RLP of the leaf, extension or branch `id`, whose payload is
    /// `payload` bytes and whose children have their references cached.
    fn write_node<S: NodeSink>(&self, id: NodeId, payload: usize, out: &mut S) {
        put_header(alloy_rlp::EMPTY_LIST_CODE, payload, out);
        match &self.nodes[id as usize] {
            Node::Leaf(prefix, value) => {
                put_string(prefix, out);
                put_string(value, out);
            }
            Node::Extension(prefix, child) => {
                put_string(prefix, out);
                self.write_children(core::slice::from_ref(child), out);
            }
            Node::Branch(children) => {
                self.write_children(children, out);
                out.put(&[alloy_rlp::EMPTY_STRING_CODE]);
            }
            Node::Null | Node::Digest(_) => unreachable!("the node has no payload"),
        }
    }

    /// Writes the RLP references of `children`, absent ones as empty strings.
    ///
    /// A digest slot points at its 32 bytes in the witness stream, where the
    /// byte before them is the string prefix `0xa0`.  The slots a branch read
    /// from the witness keeps are next to each other there, with the `0x80`
    /// of an absent child between them, so a run of such children is one
    /// copy out of the stream.  Every byte taken from the stream this way is
    /// compared or is a digest the slot points at: the prefix bytes and the
    /// `0x80`s are checked here.
    fn write_children<S: NodeSink>(&self, children: &[NodeId], out: &mut S) {
        let stream = &self.stream[..];
        let mut i = 0;
        while i < children.len() {
            let child = children[i];
            i += 1;
            if child == NONE {
                out.put(&[alloy_rlp::EMPTY_STRING_CODE]);
            } else if Self::is_digest(child) {
                let digest = (child & !DIGEST_BIT) as usize;
                if digest == 0 || stream[digest - 1] != DIGEST_STRING_CODE {
                    out.put(&[DIGEST_STRING_CODE]);
                    out.put(&stream[digest..digest + 32]);
                    continue;
                }
                let start = digest - 1;
                let mut end = digest + 32;
                while i < children.len() {
                    let next = children[i];
                    if next == NONE {
                        if stream.get(end) != Some(&alloy_rlp::EMPTY_STRING_CODE) {
                            break;
                        }
                        end += 1;
                    } else if Self::is_digest(next)
                        && (next & !DIGEST_BIT) as usize == end + 1
                        && stream[end] == DIGEST_STRING_CODE
                    {
                        end += 33;
                    } else {
                        break;
                    }
                    i += 1;
                }
                out.put(&stream[start..end]);
            } else {
                match self.refs[child as usize].as_ref().expect("the reference is cached") {
                    Ref::Bytes(b) => out.put(b),
                    Ref::Digest(d) => {
                        out.put(&[DIGEST_STRING_CODE]);
                        out.put(&d.0);
                    }
                }
            }
        }
    }

    // -- writes --------------------------------------------------------------

    /// Insert or update `key`; `true` if the trie changed.
    pub fn insert(&mut self, key: &[u8], value: Vec<u8>) -> Result<bool, Error> {
        assert!(!value.is_empty(), "value must not be empty");
        let (nibs, n) = nibbles(key);
        self.insert_internal(self.root, &nibs[..n], value.into())
    }

    /// Insert or update `key` with the RLP encoding of `value`.
    pub fn insert_rlp(&mut self, key: &[u8], value: impl Encodable) -> Result<bool, Error> {
        let (nibs, n) = nibbles(key);
        self.insert_internal(self.root, &nibs[..n], value.to_rlp().into())
    }

    #[inline]
    fn leaf(&mut self, nibs: &[u8], value: Bytes) -> NodeId {
        self.push(Node::Leaf(to_encoded_path(nibs, true).into(), value), None)
    }

    fn insert_internal(
        &mut self,
        id: NodeId,
        key_nibs: &[u8],
        value: Bytes,
    ) -> Result<bool, Error> {
        if Self::is_digest(id) {
            return Err(Error::NodeNotResolved(self.digest_at(id)));
        }
        let changed = match &mut self.nodes[id as usize] {
            Node::Null => {
                self.nodes[id as usize] = Node::Leaf(to_encoded_path(key_nibs, true).into(), value);
                true
            }
            Node::Branch(children) => {
                let Some((i, tail)) = key_nibs.split_first() else {
                    return Err(Error::ValueInBranch);
                };
                let child = children[*i as usize];
                if child != NONE {
                    if !self.insert_internal(child, tail, value)? {
                        return Ok(false);
                    }
                } else {
                    let (i, tail) = (*i as usize, tail.to_vec());
                    let leaf = self.leaf(&tail, value);
                    if let Node::Branch(children) = &mut self.nodes[id as usize] {
                        children[i] = leaf;
                    }
                }
                true
            }
            Node::Leaf(prefix, old_value) => {
                let self_nibs = prefix_nibs(prefix);
                let common_len = lcp(&self_nibs, key_nibs);
                if common_len == self_nibs.len() && common_len == key_nibs.len() {
                    if *old_value == value {
                        return Ok(false);
                    }
                    *old_value = value;
                } else if common_len == self_nibs.len() || common_len == key_nibs.len() {
                    return Err(Error::ValueInBranch);
                } else {
                    let old_value = mem::take(old_value);
                    let split = common_len + 1;
                    let mut children = [NONE; 16];
                    children[self_nibs[common_len] as usize] =
                        self.leaf(&self_nibs[split..], old_value);
                    children[key_nibs[common_len] as usize] = self.leaf(&key_nibs[split..], value);
                    self.replace_with_branch(id, &self_nibs[..common_len], children);
                }
                true
            }
            Node::Extension(prefix, existing_child) => {
                let existing_child = *existing_child;
                let self_nibs = prefix_nibs(prefix);
                let common_len = lcp(&self_nibs, key_nibs);
                if common_len == self_nibs.len() {
                    if !self.insert_internal(existing_child, &key_nibs[common_len..], value)? {
                        return Ok(false);
                    }
                } else if common_len == key_nibs.len() {
                    return Err(Error::ValueInBranch);
                } else {
                    let split = common_len + 1;
                    let mut children = [NONE; 16];
                    children[self_nibs[common_len] as usize] = if split < self_nibs.len() {
                        self.push(
                            Node::Extension(
                                to_encoded_path(&self_nibs[split..], false).into(),
                                existing_child,
                            ),
                            None,
                        )
                    } else {
                        existing_child
                    };
                    children[key_nibs[common_len] as usize] = self.leaf(&key_nibs[split..], value);
                    self.replace_with_branch(id, &self_nibs[..common_len], children);
                }
                true
            }
            Node::Digest(digest) => return Err(Error::NodeNotResolved(*digest)),
        };
        if changed {
            self.refs[id as usize] = None;
        }
        Ok(changed)
    }

    /// Node `id` becomes `branch`, under an extension for `prefix_nibs` when
    /// that is non-empty.
    fn replace_with_branch(&mut self, id: NodeId, prefix_nibs: &[u8], children: [NodeId; 16]) {
        if prefix_nibs.is_empty() {
            self.nodes[id as usize] = Node::Branch(children);
        } else {
            let branch = self.push(Node::Branch(children), None);
            self.nodes[id as usize] =
                Node::Extension(to_encoded_path(prefix_nibs, false).into(), branch);
        }
    }

    /// Delete `key`; `true` if it was present.
    pub fn delete(&mut self, key: &[u8]) -> Result<bool, Error> {
        let (nibs, n) = nibbles(key);
        self.delete_internal(self.root, &nibs[..n])
    }

    /// Deletes `key_nibs` below the node `id`.
    ///
    /// A branch left with one child collapses into it: a leaf or an extension
    /// takes the branch's nibble into its path, a branch goes under an
    /// extension for that nibble.  A child the witness does not resolve could
    /// be either, so the branch then stays as it is and is listed in
    /// `unsettled`.  The child of a branch is never empty, and an unresolved
    /// one is a digest slot, not a node.
    fn delete_internal(&mut self, id: NodeId, key_nibs: &[u8]) -> Result<bool, Error> {
        if Self::is_digest(id) {
            return Err(Error::NodeNotResolved(self.digest_at(id)));
        }
        match &self.nodes[id as usize] {
            Node::Null => return Ok(false),
            Node::Branch(children) => {
                let Some((i, tail)) = key_nibs.split_first() else {
                    return Err(Error::ValueInBranch);
                };
                let child = children[*i as usize];
                if child == NONE || !self.delete_internal(child, tail)? {
                    return Ok(false);
                }
                let i = *i as usize;
                if matches!(self.nodes[child as usize], Node::Null) {
                    if let Node::Branch(children) = &mut self.nodes[id as usize] {
                        children[i] = NONE;
                    }
                }
                let Node::Branch(children) = &self.nodes[id as usize] else { unreachable!() };
                let mut remaining = children.iter().enumerate().filter(|(_, c)| **c != NONE);
                // there is always at least one child left
                let (index, orphan) = remaining.next().map(|(i, c)| (i, *c)).unwrap();
                if remaining.next().is_none() {
                    // one child left: the branch collapses into it
                    if Self::is_digest(orphan) {
                        self.unsettled.push(id);
                    } else {
                        let new = match mem::replace(&mut self.nodes[orphan as usize], Node::Null) {
                            Node::Leaf(prefix, value) => {
                                let mut nibs = vec![index as u8];
                                nibs.extend(prefix_nibs(&prefix));
                                Node::Leaf(to_encoded_path(&nibs, true).into(), value)
                            }
                            Node::Extension(prefix, child) => {
                                let mut nibs = vec![index as u8];
                                nibs.extend(prefix_nibs(&prefix));
                                Node::Extension(to_encoded_path(&nibs, false).into(), child)
                            }
                            node @ Node::Branch(_) => {
                                // the orphan keeps its slot; the branch becomes an extension to it
                                self.nodes[orphan as usize] = node;
                                Node::Extension(
                                    to_encoded_path(&[index as u8], false).into(),
                                    orphan,
                                )
                            }
                            Node::Null | Node::Digest(_) => unreachable!(),
                        };
                        self.nodes[id as usize] = new;
                    }
                }
            }
            Node::Leaf(prefix, _) => {
                if strip_prefix_nibs(key_nibs, prefix) != Some(&[][..]) {
                    return Ok(false);
                }
                self.nodes[id as usize] = Node::Null;
            }
            Node::Extension(prefix, child) => {
                let child = *child;
                let mut self_nibs = prefix_nibs(prefix);
                let Some(tail) = strip_prefix_nibs(key_nibs, prefix) else { return Ok(false) };
                if !self.delete_internal(child, tail)? {
                    return Ok(false);
                }
                // an extension points to a branch or digest; re-establish that
                let new = match mem::replace(&mut self.nodes[child as usize], Node::Null) {
                    Node::Null => Some(Node::Null),
                    Node::Leaf(prefix, value) => {
                        self_nibs.extend(prefix_nibs(&prefix));
                        Some(Node::Leaf(to_encoded_path(&self_nibs, true).into(), value))
                    }
                    Node::Extension(prefix, grandchild) => {
                        self_nibs.extend(prefix_nibs(&prefix));
                        Some(Node::Extension(to_encoded_path(&self_nibs, false).into(), grandchild))
                    }
                    node @ (Node::Branch(_) | Node::Digest(_)) => {
                        self.nodes[child as usize] = node;
                        None
                    }
                };
                if let Some(new) = new {
                    self.nodes[id as usize] = new;
                }
            }
            Node::Digest(digest) => return Err(Error::NodeNotResolved(*digest)),
        }
        self.refs[id as usize] = None;
        Ok(true)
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

/// The nibbles of `key` in a stack buffer, and how many: keys are 32-byte
/// hashes, so the buffer needs no allocation.
///
/// # Panics
/// Panics if `key` is longer than 64 bytes.
#[inline]
fn nibbles(key: &[u8]) -> ([u8; 128], usize) {
    assert!(key.len() <= 64, "key too long");
    let mut out = [0u8; 128];
    for (i, b) in key.iter().enumerate() {
        out[2 * i] = b >> 4;
        out[2 * i + 1] = b & 0xf;
    }
    (out, 2 * key.len())
}

/// `key_nibs` with a compact-encoded `prefix` stripped off the front, without
/// materialising the prefix's nibbles.
fn strip_prefix_nibs<'a>(key_nibs: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    let (first, tail) = prefix.split_first()?;
    let mut rest = key_nibs;
    if first & 0x10 != 0 {
        let (k, r) = rest.split_first()?;
        if *k != first & 0xf {
            return None;
        }
        rest = r;
    }
    for byte in tail {
        let (k, r) = rest.split_first_chunk::<2>()?;
        if k[0] != byte >> 4 || k[1] != byte & 0xf {
            return None;
        }
        rest = r;
    }
    Some(rest)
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
        // mutations on resolved paths still agree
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
        // flip a byte inside the first node's payload
        let last = stream.len() - 1;
        stream[last] ^= 1;
        assert!(matches!(
            ArenaTrie::from_stream(oracle.hash(), Bytes::from(stream.clone())),
            Err(Error::WitnessNodeMismatch(_))
        ));
        assert!(ArenaTrie::from_stream(B256::ZERO, witness_stream(&oracle)).is_err());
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
