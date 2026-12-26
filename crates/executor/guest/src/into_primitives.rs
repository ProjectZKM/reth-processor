use std::sync::Arc;

use alloy_consensus::{
    proofs::calculate_receipt_root, Block, BlockHeader, Header, ReceiptWithBloom, TxEnvelope,
    TxReceipt,
};
use alloy_network::{Ethereum, Network};
use alloy_primitives::{Bloom, BloomInput, Log};
use reth_chainspec::{ChainSpec, EthChainSpec, EthereumHardforks, NamedChain};
use reth_consensus::HeaderValidator;
use reth_consensus_common::validation::validate_block_pre_execution;
use reth_errors::ConsensusError;
use reth_ethereum_consensus::EthBeaconConsensus;
use reth_ethereum_primitives::EthPrimitives;
use reth_execution_types::BlockExecutionOutput;
use reth_primitives_traits::{
    receipt::gas_spent_by_transactions, transaction::signed::RecoveryError, Block as _,
    GotExpected, NodePrimitives, RecoveredBlock, SealedHeader,
};

use crate::hashed_keys::{hashed_address, hashed_slot};

pub trait IntoPrimitives<N: Network>: NodePrimitives {
    fn into_primitive_block(block: N::BlockResponse) -> Self::Block;

    fn into_consensus_header(header: N::HeaderResponse) -> Header;
}

pub trait FromInput: NodePrimitives {
    fn from_input_block(block: Block<Self::SignedTx>) -> Self::Block;

    /// The block with the sender of each transaction, or an error if one cannot be recovered.
    fn recover_senders(block: Self::Block) -> Result<RecoveredBlock<Self::Block>, RecoveryError> {
        block.try_into_recovered().map_err(|_| RecoveryError::new())
    }
}

pub trait IntoInput: NodePrimitives {
    fn into_input_block(block: Self::Block) -> Block<Self::SignedTx>;

    /// The second buffer of the guest's input, the hints [`FromInput::recover_senders`] checks
    /// the senders with; empty when it takes none.
    fn sender_hints(_block: &Block<Self::SignedTx>) -> Vec<u8> {
        Vec::new()
    }
}

pub trait BlockValidator<CS>: NodePrimitives {
    fn validate_header(header: &SealedHeader, chain_spec: Arc<CS>) -> Result<(), ConsensusError>;

    /// Checks the header by itself and the body against it: the roots of the transactions and
    /// the withdrawals, the ommers and what else of the body the header states.
    fn validate_block(
        block: &RecoveredBlock<Self::Block>,
        chain_spec: Arc<CS>,
    ) -> Result<(), ConsensusError>;

    fn validate_header_against_parent(
        header: &SealedHeader,
        parent: &SealedHeader,
        chain_spec: Arc<CS>,
    ) -> Result<(), ConsensusError>;

    /// Validates the execution output against the block, and returns the
    /// logs bloom that validation checked equal to the receipts' blooms, if
    /// it checked one, so the caller need not accumulate it again.
    fn validate_block_post_execution(
        block: &RecoveredBlock<Self::Block>,
        chain_spec: Arc<CS>,
        execution_output: &BlockExecutionOutput<Self::Receipt>,
    ) -> Result<Option<Bloom>, ConsensusError>;
}

impl IntoPrimitives<Ethereum> for EthPrimitives {
    fn into_primitive_block(block: alloy_rpc_types::Block) -> Self::Block {
        let block = block.map_transactions(|tx| TxEnvelope::from(tx).into());
        block.into_consensus()
    }

    fn into_consensus_header(header: alloy_rpc_types::Header) -> Header {
        header.into()
    }
}

impl FromInput for EthPrimitives {
    fn from_input_block(block: Block<Self::SignedTx>) -> Self::Block {
        block
    }

    /// The senders checked together ([`crate::senders`]); a transaction the batch does not
    /// vouch for is recovered on its own.
    #[cfg(target_os = "zkvm")]
    fn recover_senders(block: Self::Block) -> Result<RecoveredBlock<Self::Block>, RecoveryError> {
        let signatures: Vec<_> = block
            .body
            .transactions
            .iter()
            .map(|tx| (tx.signature(), tx.signature_hash()))
            .collect();
        let checked = crate::senders::recover(&signatures);
        let senders = block
            .body
            .transactions
            .iter()
            .zip(checked)
            .map(|(tx, sender)| {
                sender.map_or_else(
                    || alloy_consensus::transaction::SignerRecoverable::recover_signer(tx),
                    Ok,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(RecoveredBlock::new_unhashed(block, senders))
    }
}

impl IntoInput for EthPrimitives {
    fn into_input_block(block: Self::Block) -> Block<Self::SignedTx> {
        block
    }

    fn sender_hints(block: &Block<Self::SignedTx>) -> Vec<u8> {
        crate::sender_hints::sender_hints(
            block.body.transactions.iter().map(|tx| (tx.signature(), tx.signature_hash())),
        )
    }
}

/// The bloom of `logs`, as [`alloy_primitives::logs_bloom`] computes it, with the
/// keccak of every address and topic taken through the memo of trie keys
/// ([`hashed_address`], [`hashed_slot`]).
///
/// A block's logs name the same few contracts and event signatures over and
/// over, and the bloom hashes each of them once per log.  In the zkVM each
/// hash is a keccak precompile call; the memo makes it one call per distinct
/// address or topic of the block.
pub fn logs_bloom<'a>(logs: impl IntoIterator<Item = &'a Log>) -> Bloom {
    let mut bloom = Bloom::ZERO;
    for log in logs {
        bloom.accrue(BloomInput::Hash(hashed_address(log.address)));
        for topic in log.topics() {
            bloom.accrue(BloomInput::Hash(hashed_slot(*topic)));
        }
    }
    bloom
}

impl BlockValidator<ChainSpec> for EthPrimitives {
    fn validate_header(
        header: &SealedHeader,
        chain_spec: Arc<ChainSpec>,
    ) -> Result<(), ConsensusError> {
        let validator = EthBeaconConsensus::new(chain_spec.clone());

        handle_custom_chains(validator.validate_header(header), chain_spec)
    }

    fn validate_block(
        recovered: &RecoveredBlock<Self::Block>,
        chain_spec: Arc<ChainSpec>,
    ) -> Result<(), ConsensusError> {
        Self::validate_header(recovered.sealed_header(), chain_spec.clone())?;

        validate_block_pre_execution(recovered.sealed_block(), &chain_spec)
    }

    fn validate_header_against_parent(
        header: &SealedHeader,
        parent: &SealedHeader,
        chain_spec: Arc<ChainSpec>,
    ) -> Result<(), ConsensusError> {
        let validator = EthBeaconConsensus::new(chain_spec);

        validator.validate_header_against_parent(header, parent)
    }

    fn validate_block_post_execution(
        block: &RecoveredBlock<Self::Block>,
        chain_spec: Arc<ChainSpec>,
        execution_output: &BlockExecutionOutput<Self::Receipt>,
    ) -> Result<Option<Bloom>, ConsensusError> {
        let header = block.header();
        let receipts = &execution_output.result.receipts;
        let requests = &execution_output.result.requests;
        if !chain_spec.is_byzantium_active_at_block(header.number()) {
            reth_ethereum_consensus::validate_block_post_execution(
                block,
                &chain_spec,
                receipts,
                requests,
            )?;
            return Ok(None);
        }

        let cumulative_gas_used =
            receipts.last().map(|receipt| receipt.cumulative_gas_used()).unwrap_or(0);
        if header.gas_used() != cumulative_gas_used {
            return Err(ConsensusError::BlockGasUsed {
                gas: GotExpected { got: cumulative_gas_used, expected: header.gas_used() },
                gas_spent_by_tx: gas_spent_by_transactions(receipts),
            });
        }

        let receipts_with_bloom = receipts
            .iter()
            .map(|receipt| ReceiptWithBloom::new(receipt, logs_bloom(receipt.logs())))
            .collect::<Vec<_>>();
        let receipts_root = calculate_receipt_root(&receipts_with_bloom);
        if receipts_root != header.receipts_root() {
            return Err(ConsensusError::BodyReceiptRootDiff(
                GotExpected { got: receipts_root, expected: header.receipts_root() }.into(),
            ));
        }
        let bloom = receipts_with_bloom.iter().fold(Bloom::ZERO, |bloom, r| bloom | r.logs_bloom);
        if bloom != header.logs_bloom() {
            return Err(ConsensusError::BodyBloomLogDiff(
                GotExpected { got: bloom, expected: header.logs_bloom() }.into(),
            ));
        }

        if chain_spec.is_prague_active_at_timestamp(header.timestamp()) {
            let Some(header_requests_hash) = header.requests_hash() else {
                return Err(ConsensusError::RequestsHashMissing);
            };
            let requests_hash = requests.requests_hash();
            if requests_hash != header_requests_hash {
                return Err(ConsensusError::BodyRequestsHashDiff(
                    GotExpected::new(requests_hash, header_requests_hash).into(),
                ));
            }
        }

        Ok(Some(bloom))
    }
}

#[cfg(feature = "optimism")]
impl IntoPrimitives<op_alloy_network::Optimism> for reth_optimism_primitives::OpPrimitives {
    fn into_primitive_block(
        block: alloy_rpc_types::Block<op_alloy_rpc_types::Transaction>,
    ) -> Self::Block {
        let block = block.map_transactions(|tx| tx.inner.inner.into_inner());
        block.into_consensus()
    }

    fn into_consensus_header(header: alloy_rpc_types::Header) -> Header {
        header.into()
    }
}

#[cfg(feature = "optimism")]
impl FromInput for reth_optimism_primitives::OpPrimitives {
    fn from_input_block(block: Block<Self::SignedTx>) -> Self::Block {
        block
    }
}

#[cfg(feature = "optimism")]
impl IntoInput for reth_optimism_primitives::OpPrimitives {
    fn into_input_block(block: Self::Block) -> Block<Self::SignedTx> {
        block
    }
}

#[cfg(feature = "optimism")]
impl BlockValidator<reth_optimism_chainspec::OpChainSpec>
    for reth_optimism_primitives::OpPrimitives
{
    fn validate_header(
        header: &SealedHeader,
        chain_spec: Arc<reth_optimism_chainspec::OpChainSpec>,
    ) -> Result<(), ConsensusError> {
        let validator = reth_optimism_consensus::OpBeaconConsensus::new(chain_spec);

        validator.validate_header(header)
    }

    fn validate_block(
        recovered: &RecoveredBlock<Self::Block>,
        chain_spec: Arc<reth_optimism_chainspec::OpChainSpec>,
    ) -> Result<(), ConsensusError> {
        Self::validate_header(recovered.sealed_header(), chain_spec.clone())?;

        reth_optimism_consensus::validation::validate_body_against_header_op(
            chain_spec,
            recovered.body(),
            recovered.header(),
        )?;

        Ok(())
    }

    fn validate_header_against_parent(
        header: &SealedHeader,
        parent: &SealedHeader,
        chain_spec: Arc<reth_optimism_chainspec::OpChainSpec>,
    ) -> Result<(), ConsensusError> {
        let validator = reth_optimism_consensus::OpBeaconConsensus::new(chain_spec);

        validator.validate_header_against_parent(header, parent)
    }

    fn validate_block_post_execution(
        block: &RecoveredBlock<Self::Block>,
        chain_spec: Arc<reth_optimism_chainspec::OpChainSpec>,
        execution_output: &BlockExecutionOutput<Self::Receipt>,
    ) -> Result<Option<Bloom>, ConsensusError> {
        reth_optimism_consensus::validate_block_post_execution(
            block.header(),
            &chain_spec,
            &execution_output.result,
        )?;
        Ok(None)
    }
}

fn handle_custom_chains(
    result: Result<(), ConsensusError>,
    chain_spec: Arc<ChainSpec>,
) -> Result<(), ConsensusError> {
    let err = if let Err(err) = result { err } else { return Ok(()) };

    let chain = if let Ok(chain) = NamedChain::try_from(chain_spec.chain_id()) {
        chain
    } else {
        return Err(err)
    };

    match chain {
        NamedChain::Linea | NamedChain::LineaSepolia | NamedChain::LineaGoerli => {
            // Skip extra data and Merge difficulty checks for Linea chains
            if matches!(
                err,
                ConsensusError::ExtraDataExceedsMax { .. } |
                    ConsensusError::TheMergeDifficultyIsNotZero
            ) {
                Ok(())
            } else {
                Err(err)
            }
        }
        _ => Err(err),
    }
}

#[cfg(test)]
mod bloom_tests {
    use alloy_primitives::{Address, Bytes, Log, B256};

    /// Logs with zero to four topics that repeat a few addresses and topics:
    /// the bloom from the hashes of the key memo is the bloom alloy computes
    /// from the logs, for every prefix of the list.
    #[test]
    fn logs_bloom_is_the_bloom_alloy_computes() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut word = || {
            let mut word = [0u8; 32];
            for chunk in word.chunks_mut(8) {
                chunk.copy_from_slice(&next().to_be_bytes());
            }
            B256::from(word)
        };
        let addresses: Vec<Address> = (0..5).map(|_| Address::from_word(word())).collect();
        let topics: Vec<B256> = (0..7).map(|_| word()).collect();
        let logs: Vec<Log> = (0..200)
            .map(|_| {
                let address = addresses[next() as usize % addresses.len()];
                let count = next() as usize % 5;
                let topics = (0..count).map(|_| topics[next() as usize % topics.len()]).collect();
                Log::new_unchecked(address, topics, Bytes::new())
            })
            .collect();
        for end in [0, 1, 2, 17, 200] {
            assert_eq!(
                super::logs_bloom(&logs[..end]),
                alloy_primitives::logs_bloom(&logs[..end]),
                "{end} logs"
            );
        }
    }
}

#[cfg(test)]
mod post_execution_tests {
    use alloy_consensus::{
        proofs::calculate_receipt_root, Block, Header, ReceiptWithBloom, TxType,
    };
    use alloy_primitives::{Address, Bloom, Bytes, Log, B256};
    use reth_chainspec::{EthereumHardforks, MAINNET};
    use reth_errors::ConsensusError;
    use reth_ethereum_primitives::{EthPrimitives, Receipt};
    use reth_execution_types::BlockExecutionOutput;
    use reth_primitives_traits::RecoveredBlock;

    use super::BlockValidator;

    type EthBlock = <EthPrimitives as reth_primitives_traits::NodePrimitives>::Block;

    /// Three receipts with logs, and two requests.
    fn output() -> BlockExecutionOutput<Receipt> {
        let log = |byte: u8, topics: usize| {
            Log::new_unchecked(
                Address::repeat_byte(byte),
                (0..topics).map(|i| B256::repeat_byte(byte + i as u8)).collect(),
                Bytes::from(vec![byte; 5]),
            )
        };
        let receipt = |success, cumulative_gas_used, logs| Receipt {
            tx_type: TxType::Eip1559,
            success,
            cumulative_gas_used,
            logs,
        };
        let mut requests = alloy_evm::block::BlockExecutionResult::<Receipt>::default().requests;
        requests.push_request_with_type(0u8, vec![0x11; 192]);
        requests.push_request_with_type(1u8, vec![0x22; 76]);
        BlockExecutionOutput {
            result: alloy_evm::block::BlockExecutionResult {
                receipts: vec![
                    receipt(true, 21_000, vec![]),
                    receipt(true, 90_000, vec![log(1, 3), log(2, 0)]),
                    receipt(false, 150_000, vec![log(1, 3), log(7, 4)]),
                ],
                requests,
                gas_used: 150_000,
                blob_gas_used: 0,
            },
            state: Default::default(),
        }
    }

    /// A header after Prague on mainnet that the receipts and requests of `output` match.
    fn header(output: &BlockExecutionOutput<Receipt>) -> Header {
        let receipts = &output.result.receipts;
        let with_bloom = receipts
            .iter()
            .map(|r| ReceiptWithBloom::new(r, alloy_primitives::logs_bloom(&r.logs)))
            .collect::<Vec<_>>();
        Header {
            number: 23_000_000,
            timestamp: 1_760_000_000,
            gas_used: 150_000,
            receipts_root: calculate_receipt_root(&with_bloom),
            logs_bloom: with_bloom.iter().fold(Bloom::ZERO, |bloom, r| bloom | r.logs_bloom),
            requests_hash: Some(output.result.requests.requests_hash()),
            ..Default::default()
        }
    }

    /// The result of the guest's validation, after checking that reth's function returns
    /// the same result for the same block and output.
    fn validate(
        header: Header,
        output: &BlockExecutionOutput<Receipt>,
    ) -> Result<Option<Bloom>, ConsensusError> {
        let block = RecoveredBlock::new_unhashed(EthBlock::new(header, Default::default()), vec![]);
        let ours = EthPrimitives::validate_block_post_execution(&block, MAINNET.clone(), output);
        let reth = reth_ethereum_consensus::validate_block_post_execution(
            &block,
            &MAINNET.clone(),
            &output.result.receipts,
            &output.result.requests,
        );
        assert_eq!(ours.clone().map(|_| ()), reth);
        ours
    }

    #[test]
    fn a_matching_block_passes_with_its_bloom() {
        let output = output();
        let header = header(&output);
        assert!(MAINNET.is_prague_active_at_timestamp(header.timestamp));
        assert_ne!(header.logs_bloom, Bloom::ZERO);
        let no_requests = alloy_evm::block::BlockExecutionResult::<Receipt>::default().requests;
        assert_ne!(header.requests_hash, Some(no_requests.requests_hash()));
        assert_eq!(validate(header.clone(), &output), Ok(Some(header.logs_bloom)));
    }

    #[test]
    fn each_violated_check_gives_the_error_of_reth() {
        let output = output();
        let good = header(&output);

        let mut header = good.clone();
        header.gas_used += 1;
        assert!(matches!(validate(header, &output), Err(ConsensusError::BlockGasUsed { .. })));

        let mut header = good.clone();
        header.receipts_root.0[31] ^= 1;
        assert!(matches!(validate(header, &output), Err(ConsensusError::BodyReceiptRootDiff(_))));

        let mut header = good.clone();
        header.logs_bloom.0[100] ^= 0x10;
        assert!(matches!(validate(header, &output), Err(ConsensusError::BodyBloomLogDiff(_))));

        let mut header = good.clone();
        header.requests_hash = Some(B256::repeat_byte(9));
        assert!(matches!(validate(header, &output), Err(ConsensusError::BodyRequestsHashDiff(_))));

        let mut header = good.clone();
        header.requests_hash = None;
        assert!(matches!(validate(header, &output), Err(ConsensusError::RequestsHashMissing)));

        let mut header = good.clone();
        header.logs_bloom.0[100] ^= 0x10;
        header.requests_hash = Some(B256::repeat_byte(9));
        assert!(matches!(validate(header, &output), Err(ConsensusError::BodyBloomLogDiff(_))));

        let mut changed = output.clone();
        changed.result.requests.push_request_with_type(2u8, vec![0x33; 96]);
        assert!(matches!(
            validate(good.clone(), &changed),
            Err(ConsensusError::BodyRequestsHashDiff(_))
        ));
        changed.result.requests = Default::default();
        assert!(matches!(
            validate(good.clone(), &changed),
            Err(ConsensusError::BodyRequestsHashDiff(_))
        ));

        let mut output = output;
        output.result.receipts[1].logs[0].data.topics_mut_unchecked()[2].0[0] ^= 1;
        assert!(matches!(
            validate(good.clone(), &output),
            Err(ConsensusError::BodyReceiptRootDiff(_))
        ));
        output.result.receipts[2].cumulative_gas_used -= 1;
        assert!(matches!(validate(good, &output), Err(ConsensusError::BlockGasUsed { .. })));
    }
}
