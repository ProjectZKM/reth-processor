use alloy_primitives::{keccak256, map::HashMap, Address, Bytes, B256};
use alloy_rpc_types::EIP1186AccountProofResponse;
use reth_trie::{AccountProof, HashedPostState, HashedStorage, TrieAccount};
use serde::{Deserialize, Serialize};

#[cfg(feature = "execution-witness")]
mod execution_witness;

/// Module containing MPT code adapted from `zeth`.
mod mpt;
pub use mpt::Error;
use mpt::{
    mpt_from_proof, parse_proof, proofs_to_tries, resolve_nodes, transition_proofs_to_tries,
    MptNode,
};

/// Ethereum state trie and account storage tries.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EthereumState {
    pub state_trie: MptNode,
    pub storage_tries: HashMap<B256, MptNode>,
}

impl EthereumState {
    /// Builds Ethereum state tries from relevant proofs before and after a state transition.
    pub fn from_transition_proofs(
        state_root: B256,
        parent_proofs: &HashMap<Address, AccountProof>,
        proofs: &HashMap<Address, AccountProof>,
    ) -> Result<Self, FromProofError> {
        transition_proofs_to_tries(state_root, parent_proofs, proofs)
    }

    /// Builds Ethereum state tries from relevant proofs from a given state.
    pub fn from_proofs(
        state_root: B256,
        proofs: &HashMap<Address, AccountProof>,
    ) -> Result<Self, FromProofError> {
        proofs_to_tries(state_root, proofs)
    }

    /// Builds Ethereum state tries from a EIP-1186 proof.
    pub fn from_account_proof(proof: EIP1186AccountProofResponse) -> Result<Self, FromProofError> {
        let mut storage_tries = HashMap::with_hasher(Default::default());
        let mut storage_nodes = HashMap::with_hasher(Default::default());
        let mut storage_root_node = MptNode::default();

        for storage_proof in &proof.storage_proof {
            let proof_nodes = parse_proof(&storage_proof.proof)?;
            mpt_from_proof(&proof_nodes)?;

            // the first node in the proof is the root
            if let Some(node) = proof_nodes.first() {
                storage_root_node = node.clone();
            }

            proof_nodes.into_iter().for_each(|node| {
                storage_nodes.insert(node.reference(), node);
            });
        }

        storage_tries
            .insert(keccak256(proof.address), resolve_nodes(&storage_root_node, &storage_nodes));

        let state = EthereumState {
            state_trie: MptNode::from_account_proof(&proof.account_proof)?,
            storage_tries,
        };

        Ok(state)
    }

    #[cfg(feature = "execution-witness")]
    pub fn from_execution_witness(state: &Vec<Bytes>, pre_state_root: B256) -> Self {
        let (state_trie, storage_tries) =
            execution_witness::build_validated_tries(state, pre_state_root).unwrap();

        Self { state_trie, storage_tries }
    }

    /// Mutates state based on diffs provided in [`HashedPostState`].
    ///
    /// In every trie the insertions come before the deletions. A deletion that leaves a branch
    /// with one child needs that child resolved ([`MptNode::delete`]); in this order that
    /// happens only where the updated trie has the collapse, and not where an insertion of the
    /// same block would have given the branch another child.
    ///
    /// # Panics
    /// Panics if the tries lack a node that the update needs.
    pub fn update(&mut self, post_state: &HashedPostState) {
        let mut removed = Vec::new();
        for (hashed_address, account) in post_state.accounts.iter() {
            match account {
                Some(account) => {
                    let state_storage = &post_state
                        .storages
                        .get(hashed_address)
                        .cloned()
                        .unwrap_or_else(|| HashedStorage::new(false));

                    let storage_root = if state_storage.is_empty() {
                        // Preserve the existing storage root when witness lacks the storage trie.
                        self.state_trie
                            .get_rlp::<TrieAccount>(hashed_address.as_slice())
                            .ok()
                            .flatten()
                            .map(|existing| existing.storage_root)
                            .unwrap_or_else(|| {
                                self.storage_tries.entry(*hashed_address).or_default().hash()
                            })
                    } else {
                        let storage_trie = self.storage_tries.entry(*hashed_address).or_default();

                        if state_storage.wiped {
                            storage_trie.clear();
                        }

                        let (deleted, written): (Vec<_>, Vec<_>) =
                            state_storage.storage.iter().partition(|(_, value)| value.is_zero());
                        for (key, value) in written {
                            storage_trie.insert_rlp(key.as_slice(), *value).unwrap();
                        }
                        for (key, _) in deleted {
                            storage_trie.delete(key.as_slice()).unwrap();
                        }

                        storage_trie.hash()
                    };

                    let state_account = TrieAccount {
                        nonce: account.nonce,
                        balance: account.balance,
                        storage_root,
                        code_hash: account.get_bytecode_hash(),
                    };
                    self.state_trie.insert_rlp(hashed_address.as_slice(), state_account).unwrap();
                }
                None => removed.push(hashed_address),
            }
        }
        for hashed_address in removed {
            self.state_trie.delete(hashed_address.as_slice()).unwrap();
        }
    }

    /// Computes the state root.
    pub fn state_root(&self) -> B256 {
        self.state_trie.hash()
    }
}

impl core::fmt::Debug for EthereumState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut ds = f.debug_struct("EthereumState");
        ds.field("state_trie", &self.state_trie);

        // Use BTreeMap for stable ordering when printing
        let ordered: std::collections::BTreeMap<_, _> = self.storage_tries.iter().collect();
        ds.field("storage_tries", &ordered);
        ds.finish()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum FromProofError {
    #[error("Node {} is not found by hash", .0)]
    NodeNotFoundByHash(usize),
    #[error("Node {} refrences invalid successor", .0)]
    NodeHasInvalidSuccessor(usize),
    #[error("Node {} cannot have children and is invalid", .0)]
    NodeCannotHaveChildren(usize),
    #[error("Found mismatched storage root after reconstruction \n account {}, found {}, expected {}", .0, .1, .2)]
    MismatchedStorageRoot(Address, B256, B256),
    #[error("Found mismatched state root after reconstruction \n found {}, expected {}", .0, .1)]
    MismatchedStateRoot(B256, B256),
    // todo: Should decode return a decoder error?
    #[error("Error decoding proofs from bytes, {}", .0)]
    DecodingError(#[from] Error),
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::U256;
    use reth_trie::EMPTY_ROOT_HASH;

    /// `n` keys whose first nibbles are 0, 1, 2, …
    fn keys(n: u8) -> Vec<B256> {
        (0..n)
            .map(|nibble| {
                (0u64..).map(|i| keccak256(i.to_be_bytes())).find(|k| k[0] >> 4 == nibble).unwrap()
            })
            .collect()
    }

    fn trie_of(keys: &[B256]) -> MptNode {
        let mut trie = MptNode::default();
        for key in keys {
            trie.insert_rlp(key.as_slice(), U256::from(1) << 200).unwrap();
        }
        trie
    }

    /// One update deletes slot `a` and writes slot `c`, while the witness gives slot `b` only
    /// by its digest. The branch keeps two children, so `b` is not needed, whatever the order
    /// in which the update lists the slots.
    #[test]
    fn a_written_slot_saves_a_deletion_from_a_hidden_sibling() {
        let slots = keys(3);
        let (a, b, c) = (slots[0], slots[1], slots[2]);
        let address = keccak256([7]);
        let account = |storage_root| TrieAccount { storage_root, ..Default::default() };

        let mut storage_trie = trie_of(&[a, b]);
        let mut state_trie = MptNode::default();
        state_trie.insert_rlp(address.as_slice(), account(storage_trie.hash())).unwrap();
        storage_trie.hide(&[1]);
        let mut state = EthereumState {
            state_trie,
            storage_tries: [(address, storage_trie)].into_iter().collect(),
        };

        let mut post_state = HashedPostState::default();
        post_state.accounts.insert(address, Some(Default::default()));
        post_state.storages.insert(
            address,
            HashedStorage::from_iter(false, [(a, U256::ZERO), (c, U256::from(1) << 200)]),
        );
        state.update(&post_state);

        let mut expected = MptNode::default();
        expected.insert_rlp(address.as_slice(), account(trie_of(&[b, c]).hash())).unwrap();
        assert_ne!(state.state_root(), EMPTY_ROOT_HASH);
        assert_eq!(state.state_root(), expected.hash());
    }
}
