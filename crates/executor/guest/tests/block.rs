//! Runs small mainnet blocks through the guest's executor, on the host: valid ones, checked
//! against an execution over a plain database, and forged ones, whose state root, receipts root
//! and gas used are those of the forged block, so that only the rules for the header and the
//! body can refuse them.

use std::sync::Arc;

use alloy_consensus::{
    constants::EMPTY_WITHDRAWALS,
    proofs::{calculate_receipt_root, calculate_transaction_root, calculate_withdrawals_root},
    BlockBody, Header, SignableTransaction, TxEip1559, TxReceipt, EMPTY_OMMER_ROOT_HASH,
};
use alloy_primitives::{
    address, keccak256, map::HashMap, Address, Bloom, Bytes, Signature, TxKind, B256, B64, U256,
};
use guest_executor::{
    custom::CustomEvmFactory,
    error::ClientError,
    executor::EthClientExecutor,
    io::{EthClientExecutorInput, RawCode, TrieDB},
};
use k256::ecdsa::SigningKey;
use mpt::{ArenaState, EthereumState};
use primitives::genesis::Genesis;
use reth_chainspec::{ChainSpec, EthChainSpec};
use reth_consensus::ConsensusError;
use reth_ethereum_primitives::{Block, TransactionSigned};
use reth_evm::execute::{BasicBlockExecutor, Executor};
use reth_evm_ethereum::EthEvmConfig;
use reth_primitives_traits::Block as _;
use reth_trie::{HashedPostState, KeccakKeyHasher, TrieAccount, EMPTY_ROOT_HASH};
use revm::{
    database::{CacheDB, EmptyDB},
    state::{AccountInfo, Bytecode},
    DatabaseRef,
};

/// The caller of the system calls, an account with a balance on mainnet.
const SYSTEM: Address = address!("0xfffffffffffffffffffffffffffffffffffffffe");
const PROBE: Address = Address::repeat_byte(0xb0);
const DESTROYED: Address = Address::repeat_byte(0xd0);
const PAID: Address = Address::repeat_byte(0x11);
const WITHDRAWN: Address = Address::repeat_byte(0x22);

/// Osaka with the second blob schedule.
const TIMESTAMP: u64 = 1_798_000_000;
const GAS_LIMIT: u64 = 120_000_000;
const GWEI: u128 = 1_000_000_000;
const BLOB: u64 = 131_072;

fn chain_spec() -> Arc<ChainSpec> {
    Arc::new((&Genesis::Mainnet).try_into().unwrap())
}

fn key(i: u8) -> SigningKey {
    SigningKey::from_slice(&[i + 1; 32]).unwrap()
}

fn address_of(key: &SigningKey) -> Address {
    Address::from_public_key(key.verifying_key())
}

fn transaction(nonce: u64, to: Address, value: u64, gas: u64) -> TxEip1559 {
    TxEip1559 {
        chain_id: 1,
        nonce,
        gas_limit: gas,
        max_fee_per_gas: 3 * GWEI,
        max_priority_fee_per_gas: GWEI,
        to: TxKind::Call(to),
        value: U256::from(value),
        ..Default::default()
    }
}

fn sign(sender: u8, tx: TxEip1559) -> TransactionSigned {
    let (signature, id) =
        key(sender).sign_prehash_recoverable(tx.signature_hash().as_slice()).unwrap();
    let signature = Signature::from_signature_and_parity(signature, id.is_y_odd());
    tx.into_signed(signature).into()
}

/// The accounts before the block.
fn accounts() -> Vec<(Address, AccountInfo)> {
    let funds = U256::from(10u64).pow(U256::from(20));
    let plain = |balance| AccountInfo { balance, ..Default::default() };
    let contract = |code: &[u8]| {
        let code = Bytecode::new_raw(Bytes::copy_from_slice(code));
        AccountInfo {
            balance: U256::from(5),
            nonce: 1,
            code_hash: code.hash_slow(),
            code: Some(code),
        }
    };
    let mut push_system = vec![0x73];
    push_system.extend_from_slice(SYSTEM.as_slice());

    // SSTORE(0, BALANCE(SYSTEM)), SSTORE(1, EXTCODEHASH(SYSTEM))
    let mut probe = push_system.clone();
    probe.extend([0x31, 0x5f, 0x55]);
    probe.extend(&push_system);
    probe.extend([0x3f, 0x60, 1, 0x55, 0x00]);
    // SELFDESTRUCT(SYSTEM)
    let mut destroyed = push_system;
    destroyed.push(0xff);

    let mut accounts = vec![
        (SYSTEM, plain(U256::from(42))),
        (PROBE, contract(&probe)),
        (DESTROYED, contract(&destroyed)),
        (WITHDRAWN, plain(U256::from(7))),
    ];
    accounts.extend((0..4).map(|i| (address_of(&key(i)), plain(funds))));
    accounts.extend((0..40).map(|i: u8| {
        (Address::from_slice(&keccak256([i])[..20]), plain(U256::from(i as u64 + 1)))
    }));
    accounts
}

fn state() -> EthereumState {
    let mut state = EthereumState::default();
    for (address, account) in accounts() {
        let account = TrieAccount {
            nonce: account.nonce,
            balance: account.balance,
            storage_root: EMPTY_ROOT_HASH,
            code_hash: account.code_hash,
        };
        state.state_trie.insert_rlp(keccak256(address).as_slice(), account).unwrap();
    }
    state
}

fn parent() -> Header {
    Header {
        number: 26_999_999,
        timestamp: TIMESTAMP - 12,
        gas_limit: GAS_LIMIT,
        gas_used: GAS_LIMIT / 2,
        base_fee_per_gas: Some(GWEI as u64),
        state_root: state().state_root(),
        ommers_hash: EMPTY_OMMER_ROOT_HASH,
        withdrawals_root: Some(EMPTY_WITHDRAWALS),
        blob_gas_used: Some(0),
        excess_blob_gas: Some(0),
        parent_beacon_block_root: Some(B256::ZERO),
        requests_hash: Some(B256::ZERO),
        ..Default::default()
    }
}

fn withdrawal(amount: u64) -> alloy_consensus::private::alloy_eips::eip4895::Withdrawal {
    alloy_consensus::private::alloy_eips::eip4895::Withdrawal {
        index: 1,
        validator_index: 2,
        address: WITHDRAWN,
        amount,
    }
}

/// A block with `transactions` and one withdrawal whose header states what the rules ask for;
/// what the execution gives is left to [`seal`].
fn block(transactions: Vec<TransactionSigned>) -> Block {
    let parent = parent();
    let body =
        BlockBody { transactions, ommers: vec![], withdrawals: Some(vec![withdrawal(3)].into()) };
    let header = Header {
        parent_hash: parent.hash_slow(),
        number: parent.number + 1,
        timestamp: TIMESTAMP,
        gas_limit: GAS_LIMIT,
        base_fee_per_gas: chain_spec().next_block_base_fee(&parent, TIMESTAMP),
        beneficiary: Address::repeat_byte(0xfe),
        ommers_hash: EMPTY_OMMER_ROOT_HASH,
        transactions_root: calculate_transaction_root(&body.transactions),
        withdrawals_root: Some(calculate_withdrawals_root(body.withdrawals.as_ref().unwrap())),
        blob_gas_used: Some(0),
        excess_blob_gas: Some(0),
        parent_beacon_block_root: Some(B256::repeat_byte(9)),
        mix_hash: B256::repeat_byte(8),
        nonce: B64::ZERO,
        ..Default::default()
    };
    Block { header, body }
}

/// Runs the block over a plain database and sets the fields that depend on the execution; the
/// state after it.
fn seal(block: &mut Block) -> EthereumState {
    let mut db = CacheDB::new(EmptyDB::default());
    for (address, account) in accounts() {
        db.insert_account_info(address, account);
    }
    let config = EthEvmConfig::new_with_evm_factory(chain_spec(), CustomEvmFactory::new(None));
    let recovered = block.clone().try_into_recovered().unwrap();
    let output = BasicBlockExecutor::new(config, db).execute(&recovered).unwrap();
    let receipts: Vec<_> = output.result.receipts.iter().map(|r| r.with_bloom_ref()).collect();
    let mut after = state();
    after.update(&HashedPostState::from_bundle_state::<KeccakKeyHasher>(&output.state.state));
    block.header.state_root = after.state_root();
    block.header.receipts_root = calculate_receipt_root(&receipts);
    block.header.logs_bloom = receipts.iter().fold(Bloom::ZERO, |b, r| b | r.logs_bloom);
    block.header.gas_used = output.result.gas_used;
    block.header.requests_hash = Some(output.result.requests.requests_hash());
    after
}

fn input(block: Block) -> EthClientExecutorInput {
    let codes: Vec<_> = accounts().into_iter().filter_map(|(_, account)| account.code).collect();
    EthClientExecutorInput {
        current_block: block,
        ancestor_headers: vec![parent()],
        parent_state: state().to_witness_state(),
        code_hashes: codes.iter().map(|code| code.hash_slow()).collect(),
        bytecodes: codes.iter().map(|code| RawCode::new(code.original_byte_slice())).collect(),
        genesis: Genesis::Mainnet,
        custom_beneficiary: None,
        opcode_tracking: false,
        recovery_hints: vec![],
    }
}

fn run(input: EthClientExecutorInput) -> Result<B256, ClientError> {
    EthClientExecutor::eth(chain_spec(), None).execute(input).map(|(header, _)| header.hash_slow())
}

/// Three transfers of three accounts.
fn transfers() -> Vec<TransactionSigned> {
    (0..3).map(|i| sign(i, transaction(0, PAID, 10 + i as u64, 21_000))).collect()
}

/// What refuses the block that `forge` makes of one with [`transfers`], sealed after it.
fn refusal(forge: impl FnOnce(&mut Block)) -> ConsensusError {
    let mut forged = block(transfers());
    forge(&mut forged);
    seal(&mut forged);
    refused(forged)
}

fn refused(block: Block) -> ConsensusError {
    match run(input(block)) {
        Err(ClientError::InvalidBlock(error)) => error,
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_valid_block_is_accepted() {
    let mut block = block(transfers());
    seal(&mut block);
    let hash = block.header.hash_slow();
    assert_eq!(run(input(block)).unwrap(), hash);
}

#[test]
fn a_body_that_is_not_the_headers_is_refused() {
    use ConsensusError::*;
    let more = refusal(|b| b.body.withdrawals.as_mut().unwrap()[0].amount = 1_000_000_000_000_000);
    assert!(matches!(more, BodyWithdrawalsRootDiff(_)), "{more}");
    let none = refusal(|b| b.body.withdrawals = Some(vec![].into()));
    assert!(matches!(none, BodyWithdrawalsRootDiff(_)), "{none}");
    let dropped = refusal(|b| drop(b.body.transactions.pop()));
    assert!(matches!(dropped, BodyTransactionRootDiff(_)), "{dropped}");
    let swapped = refusal(|b| b.body.transactions.swap(0, 2));
    assert!(matches!(swapped, BodyTransactionRootDiff(_)), "{swapped}");
    let added = refusal(|b| {
        b.body.transactions.push(sign(3, transaction(0, PAID, 1, 21_000)));
    });
    assert!(matches!(added, BodyTransactionRootDiff(_)), "{added}");
    let zero = refusal(|b| b.header.transactions_root = B256::ZERO);
    assert!(matches!(zero, BodyTransactionRootDiff(_)), "{zero}");
    let blobs = refusal(|b| b.header.blob_gas_used = Some(BLOB));
    assert!(matches!(blobs, BlobGasUsedDiff(_)), "{blobs}");
}

#[test]
fn a_header_against_the_rules_is_refused() {
    use ConsensusError::*;
    let ommers = refusal(|b| b.header.ommers_hash = B256::ZERO);
    assert!(matches!(ommers, TheMergeOmmerRootIsNotEmpty), "{ommers}");
    let difficulty = refusal(|b| b.header.difficulty = U256::from(1));
    assert!(matches!(difficulty, TheMergeDifficultyIsNotZero), "{difficulty}");
    let nonce = refusal(|b| b.header.nonce = B64::with_last_byte(1));
    assert!(matches!(nonce, TheMergeNonceIsNotZero), "{nonce}");
    let extra = refusal(|b| b.header.extra_data = vec![0; 33].into());
    assert!(matches!(extra, ExtraDataExceedsMax { .. }), "{extra}");
}

#[test]
fn a_header_that_does_not_follow_its_parent_is_refused() {
    use ConsensusError::*;
    let fee = refusal(|b| *b.header.base_fee_per_gas.as_mut().unwrap() += 1);
    assert!(matches!(fee, BaseFeeDiff(_)), "{fee}");
    let more_gas = refusal(|b| b.header.gas_limit += GAS_LIMIT / 1024);
    assert!(matches!(more_gas, GasLimitInvalidIncrease { .. }), "{more_gas}");
    let less_gas = refusal(|b| b.header.gas_limit -= GAS_LIMIT / 1024);
    assert!(matches!(less_gas, GasLimitInvalidDecrease { .. }), "{less_gas}");
    let time = refusal(|b| b.header.timestamp = TIMESTAMP - 12);
    assert!(matches!(time, TimestampIsInPast { .. }), "{time}");
    let excess = refusal(|b| b.header.excess_blob_gas = Some(BLOB));
    assert!(matches!(excess, ExcessBlobGasDiff { .. }), "{excess}");
}

/// EIP-7934: six transactions of 1.5 MB, 9 MB of block.
#[test]
fn a_block_above_the_size_limit_is_refused() {
    let transactions = (0..6)
        .map(|nonce| {
            let mut tx = transaction(nonce, PAID, 0, 15_100_000);
            tx.input = vec![0; 1_500_000].into();
            sign(0, tx)
        })
        .collect();
    let mut large = block(transactions);
    seal(&mut large);
    let error = refused(large);
    assert!(matches!(error, ConsensusError::BlockTooLarge { .. }), "{error}");
}

/// EIP-7825: the gas limit of a transfer changes nothing that the execution gives but its
/// fees' upper bound, so the header is that of the block with the limit at the cap.
#[test]
fn a_transaction_above_the_gas_cap_is_refused() {
    let cap = 1 << 24;
    let mut at_cap = block(vec![sign(0, transaction(0, PAID, 1, cap))]);
    seal(&mut at_cap);
    run(input(at_cap.clone())).unwrap();

    let mut above = block(vec![sign(0, transaction(0, PAID, 1, cap + 1))]);
    let transactions_root = above.header.transactions_root;
    above.header = Header { transactions_root, ..at_cap.header };
    let error = refused(above);
    assert!(matches!(error, ConsensusError::TransactionGasLimitTooHigh(_)), "{error}");
}

#[test]
fn the_parent_is_the_header_of_the_parent_hash_and_the_witness() {
    let mut block = block(transfers());
    seal(&mut block);
    let honest = input(block);

    let mut other_parent = honest.clone();
    other_parent.ancestor_headers[0].gas_used += 1;
    let error = run(other_parent).unwrap_err();
    assert!(matches!(error, ClientError::InvalidHeaderParentHash(..)), "{error}");

    let mut other_state = honest;
    other_state.ancestor_headers[0].state_root = B256::ZERO;
    other_state.current_block.header.parent_hash = other_state.ancestor_headers[0].hash_slow();
    let error = run(other_state).unwrap_err();
    assert!(matches!(error, ClientError::MismatchedStateRoot), "{error}");
}

/// A block that pays the caller of the system calls, reads its balance and its code hash, and
/// destroys a contract in its favour.
#[test]
fn the_system_address_is_an_account_like_any_other() {
    let mut block = block(vec![
        sign(0, transaction(0, SYSTEM, 1, 21_000)),
        sign(1, transaction(0, PROBE, 0, 100_000)),
        sign(2, transaction(0, DESTROYED, 0, 100_000)),
        sign(3, transaction(0, PROBE, 0, 100_000)),
    ]);
    let after = seal(&mut block);
    let account = |address: Address| {
        after.state_trie.get_rlp::<TrieAccount>(keccak256(address).as_slice()).unwrap().unwrap()
    };
    assert_eq!(account(SYSTEM).balance, U256::from(42 + 1 + 5));
    let probe = &after.storage_tries[&keccak256(PROBE)];
    let slot = |i: u8| {
        probe.get_rlp::<U256>(keccak256(B256::with_last_byte(i)).as_slice()).unwrap().unwrap()
    };
    assert_eq!(slot(0), U256::from(48));
    assert_eq!(slot(1), U256::from_be_bytes(keccak256([]).0));

    let hash = block.header.hash_slow();
    assert_eq!(run(input(block)).unwrap(), hash);
}

#[test]
fn the_database_reads_the_system_address_from_the_trie() {
    let state = ArenaState::from_witness(&state().to_witness_state()).unwrap();
    let db = TrieDB::new(&state, HashMap::default(), HashMap::default());
    assert_eq!(db.basic_ref(SYSTEM).unwrap().unwrap().balance, U256::from(42));
    assert_eq!(db.basic_ref(Address::repeat_byte(0x77)).unwrap(), None);
}

/// A witness that leaves the path of the system address out is an error, not an empty account.
#[test]
#[should_panic(expected = "NodeNotResolved")]
fn an_unresolved_system_address_is_an_error() {
    let digest = EthereumState::from_proofs(state().state_root(), &HashMap::default()).unwrap();
    let state = ArenaState::from_witness(&digest.to_witness_state()).unwrap();
    let _ = TrieDB::new(&state, HashMap::default(), HashMap::default()).basic_ref(SYSTEM);
}
