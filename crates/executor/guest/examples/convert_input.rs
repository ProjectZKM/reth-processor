//! Converts a saved input whose witness streams have a tag byte before every node, the format
//! before the word-aligned one, to the guest's stdin: `convert_input IN OUT`. The block is run
//! for the hints of its `ecrecover` calls.
//!
//! `IN` is a block input, bare or as the first of the buffers of the prover's stdin (a count,
//! then each buffer with its length). `OUT` is the stdin that the host writes for the block.

use std::sync::Arc;

use alloy_primitives::Bytes;
use guest_executor::{
    executor::EthClientExecutor,
    io::{map_seed, EthClientExecutorInput},
    sender_hints::recording_calls,
    IntoInput,
};
use reth_ethereum_primitives::EthPrimitives;

/// Copies the entry at `pos` of the tagged stream `old`, the bytes `1, varint(len), rlp` of a
/// node or the byte `0` of a node outside the witness, and those of its descendants; whether
/// it was a node.
fn convert(old: &[u8], pos: &mut usize, new: &mut Vec<u8>) -> bool {
    *pos += 1;
    if old[*pos - 1] == 0 {
        return false;
    }
    let (mut len, mut shift) = (0, 0);
    loop {
        let byte = old[*pos] as usize;
        *pos += 1;
        len |= (byte & 0x7f) << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            break;
        }
    }
    let node = &old[*pos..*pos + len];
    *pos += len;
    let head = new.len();
    new.extend_from_slice(&[0; 4]);
    new.extend_from_slice(node);
    new.resize(new.len().next_multiple_of(4), 0);

    let mut rest = node;
    let header = alloy_rlp::Header::decode(&mut rest).unwrap();
    let mut items = vec![];
    while header.list && !rest.is_empty() {
        let start = rest;
        let item = alloy_rlp::Header::decode(&mut rest).unwrap();
        rest = &rest[item.payload_length..];
        items.push((item, &start[..start.len() - rest.len()]));
    }
    let children = match items.len() {
        17 => &items[..16],
        2 if items[0].1[items[0].1.len() - items[0].0.payload_length] & 0x20 == 0 => &items[1..],
        _ => &[],
    };
    let mut mask = 0;
    for (i, (item, _)) in children.iter().enumerate() {
        if !item.list && item.payload_length == 32 {
            mask |= (convert(old, pos, new) as u32) << i;
        }
    }
    new[head..head + 4].copy_from_slice(&(len as u32 | mask << 16).to_le_bytes());
    true
}

fn stream(old: &Bytes) -> Bytes {
    let (mut pos, mut new) = (0, vec![]);
    convert(old, &mut pos, &mut new);
    assert_eq!(pos, old.len());
    new.into()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let raw = std::fs::read(&args[1]).expect("read the input");
    let block = match bincode::deserialize::<Vec<Vec<u8>>>(&raw) {
        Ok(buffers) if (1..=2).contains(&buffers.len()) => buffers.into_iter().next().expect("one"),
        _ => raw,
    };
    let mut block = block;
    block.extend_from_slice(&0u64.to_le_bytes());
    let mut input: EthClientExecutorInput = bincode::deserialize(&block).expect("a block input");
    input.parent_state.state_nodes = stream(&input.parent_state.state_nodes);
    for storage in &mut input.parent_state.storage {
        storage.nodes = stream(&storage.nodes);
    }
    let executor = EthClientExecutor::eth(
        Arc::new((&input.genesis).try_into().expect("a chain")),
        input.custom_beneficiary,
    );
    let (result, recovery_hints) = recording_calls(|| executor.execute(input.clone()));
    result.expect("the block runs");
    let (bytes, streams) = input.detach();
    let mut out = vec![map_seed(), bytes, streams];
    let mut hints = EthPrimitives::sender_hints(&input.current_block);
    if !hints.is_empty() {
        hints.extend_from_slice(&recovery_hints);
        out.push(hints);
    }
    std::fs::write(&args[2], bincode::serialize(&out).expect("serialize")).expect("write");
}
