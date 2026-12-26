//! Adds the map seed and the sender hints to a saved guest input: `add_sender_hints IN OUT`.
//!
//! `IN` is a block input, bare or as the prover's stdin holds it (a count of buffers, then
//! each buffer with its length) as the first buffer. `OUT` is the same input after a
//! seed ([`guest_executor::io::map_seed`]) and before its hints
//! ([`guest_executor::sender_hints`]).

use guest_executor::{
    io::{map_seed, EthClientExecutorInput},
    IntoInput,
};
use reth_ethereum_primitives::EthPrimitives;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let raw = std::fs::read(&args[1]).expect("read the input");
    let block = match bincode::deserialize::<Vec<Vec<u8>>>(&raw) {
        Ok(buffers) if raw[..8] == 1u64.to_le_bytes() => buffers.into_iter().next().expect("one"),
        _ => raw,
    };
    let input: EthClientExecutorInput = bincode::deserialize(&block).expect("a block input");
    let hints = EthPrimitives::sender_hints(&input.current_block);
    let out = vec![map_seed(), block, hints];
    std::fs::write(&args[2], bincode::serialize(&out).expect("serialize")).expect("write");
}
