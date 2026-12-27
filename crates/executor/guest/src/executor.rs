use std::sync::Arc;

use alloy_consensus::{BlockHeader, Header, TxReceipt};
use alloy_primitives::{Bloom, B256};
use reth_chainspec::ChainSpec;
use reth_errors::BlockExecutionError;
use reth_evm::{
    execute::{BasicBlockExecutor, Executor},
    ConfigureEvm, OnStateHook,
};
use reth_evm_ethereum::EthEvmConfig;
use reth_execution_types::ExecutionOutcome;
use reth_primitives_traits::{Block, NodePrimitives, RecoveredBlock, SealedHeader};
use revm::{database::WrapDatabaseRef, install_crypto};
use revm_primitives::Address;

#[cfg(any(not(target_os = "zkvm"), feature = "opcode-tracking"))]
use crate::tracking::OpCodesTrackingBlockExecutor;
use crate::{
    custom::{CustomCrypto, CustomEvmFactory},
    error::ClientError,
    hashed_keys::MemoKeyHasher,
    into_primitives::FromInput,
    io::{ClientExecutorInput, TrieDB, WitnessInput},
    BlockValidator,
};

pub const DESERIALZE_INPUTS: &str = "deserialize inputs";
pub const INIT_WITNESS_DB: &str = "initialize witness db";
pub const RECOVER_SENDERS: &str = "recover senders";
pub const VALIDATE_BLOCK: &str = "validate block";
pub const BLOCK_EXECUTION: &str = "block execution";
pub const VALIDATE_EXECUTION: &str = "validate block post-execution";
pub const ACCRUE_LOG_BLOOM: &str = "accrue logs bloom";
pub const COMPUTE_STATE_ROOT: &str = "compute state root";

pub type EthClientExecutor = ClientExecutor<EthEvmConfig<ChainSpec, CustomEvmFactory>, ChainSpec>;

#[cfg(feature = "optimism")]
pub type OpClientExecutor =
    ClientExecutor<reth_optimism_evm::OpEvmConfig, reth_optimism_chainspec::OpChainSpec>;

/// An executor that executes a block inside a zkVM.
#[derive(Debug, Clone)]
pub struct ClientExecutor<C: ConfigureEvm, CS> {
    evm_config: C,
    chain_spec: Arc<CS>,
}

impl<C, CS> ClientExecutor<C, CS>
where
    C: ConfigureEvm,
    C::Primitives: FromInput + BlockValidator<CS>,
{
    pub fn execute(
        &self,
        input: ClientExecutorInput<C::Primitives>,
    ) -> Result<(Header, B256), ClientError> {
        let sealed_headers = input.sealed_headers().collect::<Vec<_>>();

        // Materialise the witnessed state (every node hash-checked) and wrap it
        // as the execution database.
        let mut state = profile_report!(INIT_WITNESS_DB, {
            mpt::ArenaState::from_witness(&input.parent_state)
                .map_err(|e| ClientError::InvalidWitness(e.to_string()))
        })?;
        let db = WrapDatabaseRef(input.witness_db(&state, &sealed_headers)?);

        let chain_id: u64 = (&input.genesis).try_into().expect("convert chain id err");

        let block_executor =
            BlockExecutor::new(self.evm_config.clone(), db, input.opcode_tracking, chain_id);

        let block = profile_report!(RECOVER_SENDERS, {
            C::Primitives::recover_senders(C::Primitives::from_input_block(
                input.current_block.clone(),
            ))
            .map_err(|_| ClientError::SignatureRecoveryFailed)
        })?;

        profile_report!(VALIDATE_BLOCK, { self.validate(&block, &sealed_headers) })?;

        let execution_output =
            profile_report!(BLOCK_EXECUTION, { block_executor.execute(&block) })?;
        #[cfg(target_os = "zkvm")]
        profile_report!(RECOVER_SENDERS, { crate::senders::check_recoveries() });

        // Validate the block post execution.
        let checked_bloom = profile_report!(VALIDATE_EXECUTION, {
            C::Primitives::validate_block_post_execution(
                &block,
                self.chain_spec.clone(),
                &execution_output,
            )
        })?;

        // The logs bloom: the one validation checked against the receipts,
        // else accumulated here.  A receipt bloom hashes every log address and
        // topic, so accumulating it again cost a keccak per log entry.
        let logs_bloom = match checked_bloom {
            Some(bloom) => bloom,
            None => {
                let mut logs_bloom = Bloom::default();
                profile_report!(ACCRUE_LOG_BLOOM, {
                    execution_output.result.receipts.iter().for_each(|r| {
                        logs_bloom.accrue_bloom(&r.bloom());
                    })
                });
                logs_bloom
            }
        };

        // Convert the output to an execution outcome.
        let executor_outcome = ExecutionOutcome::new(
            execution_output.state,
            vec![execution_output.result.receipts],
            input.current_block.header().number(),
            vec![execution_output.result.requests],
        );

        let parent_state_root = input.parent_state.state_root;

        // Verify the state root.
        let state_root = profile_report!(COMPUTE_STATE_ROOT, {
            state.update(&executor_outcome.hash_state_slow::<MemoKeyHasher>());
            state.state_root()
        });

        if state_root != input.current_block.header().state_root() {
            return Err(ClientError::MismatchedStateRoot);
        }

        // Derive the block header.
        // Note: the receipts root and gas used are verified by `validate_block_post_execution`.
        let header = Header {
            parent_hash: input.current_block.header().parent_hash(),
            ommers_hash: input.current_block.header().ommers_hash(),
            beneficiary: input.current_block.header().beneficiary(),
            state_root,
            transactions_root: input.current_block.header().transactions_root(),
            receipts_root: input.current_block.header().receipts_root(),
            logs_bloom,
            difficulty: input.current_block.header().difficulty(),
            number: input.current_block.header().number(),
            gas_limit: input.current_block.header().gas_limit(),
            gas_used: input.current_block.header().gas_used(),
            timestamp: input.current_block.header().timestamp(),
            extra_data: input.current_block.header().extra_data().clone(),
            mix_hash: input.current_block.header().mix_hash().unwrap(),
            nonce: input.current_block.header().nonce().unwrap(),
            base_fee_per_gas: input.current_block.header().base_fee_per_gas(),
            withdrawals_root: input.current_block.header().withdrawals_root(),
            blob_gas_used: input.current_block.header().blob_gas_used(),
            excess_blob_gas: input.current_block.header().excess_blob_gas(),
            parent_beacon_block_root: input.current_block.header().parent_beacon_block_root(),
            requests_hash: input.current_block.header().requests_hash(),
        };

        discard(state);
        discard(executor_outcome);

        Ok((header, parent_state_root))
    }

    /// Checks everything the block hash commits to that the execution does not: the header by
    /// itself, the body against it, and the header against its parent.
    ///
    /// The execution binds the state root, the receipts root, the bloom, the gas used and the
    /// requests hash. It takes the transactions, the withdrawals and the block's environment
    /// from the input as they are, so without these checks the hash could be that of a header
    /// with, say, the withdrawals root of one list and the state after another.
    ///
    /// `sealed_headers` are those that [`WitnessInput::witness_db`] linked by their hashes,
    /// the block's own last. The one before it is the parent: its hash is the block's
    /// `parent_hash` and its state root is that of the witness. The parent and the headers
    /// before it are not validated further, they are the claim of the proofs of their blocks.
    fn validate(
        &self,
        block: &RecoveredBlock<<C::Primitives as NodePrimitives>::Block>,
        sealed_headers: &[SealedHeader],
    ) -> Result<(), ClientError> {
        C::Primitives::validate_block(block, self.chain_spec.clone())?;
        let [.., parent, header] = sealed_headers else {
            return Err(ClientError::InvalidWitness("no parent header".into()));
        };
        C::Primitives::validate_header_against_parent(header, parent, self.chain_spec.clone())?;
        Ok(())
    }
}

/// Ends the life of a value the block no longer needs.  In the zkVM the guest
/// stops right after the block, so walking a trie or a map to free it is work
/// nobody uses and the value is left as it is; on a host it is dropped.
#[inline]
fn discard<T>(value: T) {
    #[cfg(target_os = "zkvm")]
    core::mem::forget(value);
    #[cfg(not(target_os = "zkvm"))]
    drop(value);
}

impl EthClientExecutor {
    pub fn eth(chain_spec: Arc<ChainSpec>, custom_beneficiary: Option<Address>) -> Self {
        install_crypto(CustomCrypto::default());

        Self {
            evm_config: EthEvmConfig::new_with_evm_factory(
                chain_spec.clone(),
                CustomEvmFactory::new(custom_beneficiary),
            ),
            chain_spec,
        }
    }
}

#[cfg(feature = "optimism")]
impl OpClientExecutor {
    pub fn optimism(chain_spec: Arc<reth_optimism_chainspec::OpChainSpec>) -> Self {
        install_crypto(CustomCrypto::default());

        Self {
            evm_config: reth_optimism_evm::OpEvmConfig::optimism(chain_spec.clone()),
            chain_spec,
        }
    }
}

/// Runs the block.  The executor that prints a cycle span around every opcode is a second
/// copy of the whole EVM: the guest has it only with the feature `opcode-tracking`, and without
/// it runs the block the usual way, with the same result.
enum BlockExecutor<'a, C> {
    Basic(BasicBlockExecutor<C, WrapDatabaseRef<TrieDB<'a>>>),
    #[cfg(any(not(target_os = "zkvm"), feature = "opcode-tracking"))]
    OpcodeTracking(OpCodesTrackingBlockExecutor<C, WrapDatabaseRef<TrieDB<'a>>>),
}

impl<'a, C: ConfigureEvm> BlockExecutor<'a, C> {
    fn new(
        strategy_factory: C,
        db: WrapDatabaseRef<TrieDB<'a>>,
        opcode_tracking: bool,
        _chain_id: u64,
    ) -> Self {
        #[cfg(any(not(target_os = "zkvm"), feature = "opcode-tracking"))]
        if opcode_tracking {
            return Self::OpcodeTracking(OpCodesTrackingBlockExecutor::new(strategy_factory, db));
        }
        #[cfg(not(any(not(target_os = "zkvm"), feature = "opcode-tracking")))]
        let _ = opcode_tracking;
        Self::Basic(BasicBlockExecutor::new(strategy_factory, db))
    }
}

impl<'a, C> Executor<WrapDatabaseRef<TrieDB<'a>>> for BlockExecutor<'a, C>
where
    C: ConfigureEvm,
{
    type Primitives = C::Primitives;
    type Error = BlockExecutionError;

    fn execute_one(
        &mut self,
        block: &reth_primitives_traits::RecoveredBlock<
            <Self::Primitives as reth_primitives_traits::NodePrimitives>::Block,
        >,
    ) -> Result<
        reth_execution_types::BlockExecutionResult<
            <Self::Primitives as reth_primitives_traits::NodePrimitives>::Receipt,
        >,
        Self::Error,
    > {
        match self {
            BlockExecutor::Basic(basic_block_executor) => basic_block_executor.execute_one(block),
            #[cfg(any(not(target_os = "zkvm"), feature = "opcode-tracking"))]
            BlockExecutor::OpcodeTracking(op_codes_tracking_block_executor) => {
                op_codes_tracking_block_executor.execute_one(block)
            }
        }
    }

    fn execute_one_with_state_hook<H>(
        &mut self,
        block: &reth_primitives_traits::RecoveredBlock<
            <Self::Primitives as reth_primitives_traits::NodePrimitives>::Block,
        >,
        state_hook: H,
    ) -> Result<
        reth_execution_types::BlockExecutionResult<
            <Self::Primitives as reth_primitives_traits::NodePrimitives>::Receipt,
        >,
        Self::Error,
    >
    where
        H: OnStateHook + 'static,
    {
        match self {
            BlockExecutor::Basic(basic_block_executor) => {
                basic_block_executor.execute_one_with_state_hook(block, state_hook)
            }
            #[cfg(any(not(target_os = "zkvm"), feature = "opcode-tracking"))]
            BlockExecutor::OpcodeTracking(op_codes_tracking_block_executor) => {
                op_codes_tracking_block_executor.execute_one_with_state_hook(block, state_hook)
            }
        }
    }

    fn into_state(self) -> revm::database::State<WrapDatabaseRef<TrieDB<'a>>> {
        match self {
            BlockExecutor::Basic(basic_block_executor) => basic_block_executor.into_state(),
            #[cfg(any(not(target_os = "zkvm"), feature = "opcode-tracking"))]
            BlockExecutor::OpcodeTracking(op_codes_tracking_block_executor) => {
                op_codes_tracking_block_executor.into_state()
            }
        }
    }

    fn size_hint(&self) -> usize {
        match self {
            BlockExecutor::Basic(basic_block_executor) => basic_block_executor.size_hint(),
            #[cfg(any(not(target_os = "zkvm"), feature = "opcode-tracking"))]
            BlockExecutor::OpcodeTracking(op_codes_tracking_block_executor) => {
                op_codes_tracking_block_executor.size_hint()
            }
        }
    }
}
