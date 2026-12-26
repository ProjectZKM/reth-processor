#![cfg_attr(not(test), warn(unused_crate_dependencies))]
#![cfg_attr(target_os = "zkvm", feature(asm_experimental_arch))]

/// Client program input data types.
pub mod io;
#[macro_use]
mod utils;
#[cfg(target_os = "zkvm")]
mod curve;
pub mod custom;
pub mod error;
pub mod executor;
pub mod hashed_keys;
pub mod precompiles;
pub mod sender_hints;
#[cfg(target_os = "zkvm")]
mod senders;
pub mod tracking;

mod into_primitives;
pub use into_primitives::{BlockValidator, FromInput, IntoInput, IntoPrimitives};

use alloy_primitives::{Bytes, B256};
use executor::{EthClientExecutor, DESERIALZE_INPUTS};
use io::EthClientExecutorInput;
use std::sync::Arc;

/// Verifies an Ethereum mainnet block and returns its hash, its state root and
/// its parent's.
///
/// The proof commits only the block hash, so the rules the block runs under
/// must not come from the prover: the input's chain must be mainnet, with no
/// beneficiary override (a Clique-only setting that redirects block rewards).
///
/// `input` and `streams` are the two buffers of [`io::ClientExecutorInput::detach`].
pub fn verify_block(input: &[u8], streams: Bytes) -> (B256, B256, B256) {
    println!("cycle-tracker-report-start: {DESERIALZE_INPUTS}");
    let mut input = bincode::deserialize::<EthClientExecutorInput>(input).unwrap();
    input.attach(streams).unwrap();
    println!("cycle-tracker-report-end: {DESERIALZE_INPUTS}");
    assert!(
        matches!(input.genesis, primitives::genesis::Genesis::Mainnet),
        "the guest verifies Ethereum mainnet blocks only"
    );
    assert!(input.custom_beneficiary.is_none(), "mainnet blocks pay the header's beneficiary");

    // Execute the block.
    let executor = EthClientExecutor::eth(
        Arc::new((&input.genesis).try_into().unwrap()),
        input.custom_beneficiary,
    );
    let (header, prev_state_root) = executor.execute(input).expect("failed to execute client");
    let block_hash = header.hash_slow();
    (block_hash, header.state_root, prev_state_root)
}
