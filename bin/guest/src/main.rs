#![no_main]
zkm_zkvm::entrypoint!(main);

use guest_executor::verify_block;
use std::sync::Arc;

/// Seeds the hasher of the maps, reads the input, verifies the block and commits its hash.
///
/// The seed is the first buffer and set before there is any map: who builds a block chooses the
/// keys of the maps, and must not know their hash.  It is not checked, for it cannot change a
/// result, only the cost of the maps.
///
/// The input is leaked on purpose: the witness byte streams inside it are deserialised as
/// borrows of its buffer rather than copies of it (`mpt::arena::input_bytes`), so it has to
/// outlive the whole run.  The vector is leaked as read: its capacity is the length rounded up
/// to a word, and shrinking it to a boxed slice copied the whole input.
pub fn main() {
    revm_primitives::map::seed(&zkm_zkvm::io::read_vec());

    let input: &'static [u8] = Vec::leak(zkm_zkvm::io::read_vec());

    let (block_hash, _, _) = verify_block(input);

    zkm_zkvm::io::commit(&block_hash);
}
