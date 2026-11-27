pub mod ct_proofs;

use std::mem::size_of;

use agave_feature_set::{
    disable_zk_elgamal_proof_program, reenable_zk_elgamal_proof_program,
    zk_elgamal_proof_program_enabled, FeatureSet,
};
use anchor_lang::{InstructionData, ToAccountMetas};
use bytemuck::{bytes_of, Pod};
use litesvm::{
    types::{FailedTransactionMetadata, TransactionMetadata},
    LiteSVM,
};
use remittance_stablecoin::state::*;
use solana_account::Account as SolanaAccount;
use solana_address::Address;
use solana_compute_budget_interface::ComputeBudgetInstruction;
use solana_instruction::Instruction;
use solana_keypair::Keypair;
use solana_message::Message;
use solana_signer::Signer;
use solana_system_interface::instruction as sys_ix;
use solana_transaction::Transaction;
use solana_zk_elgamal_proof_interface::{
    instruction::{close_context_state, ContextStateInfo, ProofInstruction},
    proof_data::ZkProofData,
    state::ProofContextState,
};
use spl_associated_token_account_interface::{
    address::get_associated_token_address_with_program_id,
    instruction::create_associated_token_account,
};
use spl_token_2022_interface::{
    extension::StateWithExtensionsOwned,
    state::{Account as SplTokenAccount, Mint as SplMint},
};

pub const ZK_ELGAMAL_PROOF_PROGRAM_ID: Address =
    solana_address::address!("ZkE1Gama1Proof11111111111111111111111111111");

pub fn setup_svm() -> LiteSVM {
    let mut features = FeatureSet::all_enabled();
    features.deactivate(&disable_zk_elgamal_proof_program::id());
    features.activate(&zk_elgamal_proof_program_enabled::id(), 0);
    features.activate(&reenable_zk_elgamal_proof_program::id(), 0);

    let mut svm = LiteSVM::default()
        .with_feature_set(features)
        .with_builtins()
        .with_lamports(1_000_000_000_000_000)
        .with_sysvars()
        .with_feature_accounts()
        .with_default_programs()
        .with_sigverify(true)
        .with_blockhash_check(true);

    let so_path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../target/deploy/remittance_stablecoin.so"
    );
    svm.add_program_from_file(remittance_stablecoin::ID, so_path)
        .expect("load compiled remittance_stablecoin.so; run ./scripts/build.sh first");

    svm
}

pub fn airdrop(svm: &mut LiteSVM, to: &Address, lamports: u64) {
    svm.airdrop(to, lamports).expect("airdrop failed");
}

pub fn send_tx(
    svm: &mut LiteSVM,
    ixs: &[Instruction],
    payer: &Address,
    signers: &[&Keypair],
) -> Result<TransactionMetadata, FailedTransactionMetadata> {
    svm.expire_blockhash();
    let blockhash = svm.latest_blockhash();
    let msg = Message::new_with_blockhash(ixs, Some(payer), &blockhash);
    let tx = Transaction::new(signers, msg, blockhash);
    svm.send_transaction(tx)
}

pub fn send_tx_ok(
    svm: &mut LiteSVM,
    ixs: &[Instruction],
    payer: &Address,
    signers: &[&Keypair],
) -> TransactionMetadata {
    send_tx(svm, ixs, payer, signers).unwrap_or_else(|e| {
        panic!(
            "transaction failed: {:?}\nlogs:\n{}",
            e.err,
            e.meta.logs.join("\n")
        )
    })
}

pub fn derive_config_pda(mint: &Address) -> (Address, u8) {
    Address::find_program_address(
        &[STABLECOIN_CONFIG_SEED, mint.as_ref()],
        &remittance_stablecoin::ID,
    )
}

pub fn derive_ata(owner: &Address, mint: &Address) -> Address {
    get_associated_token_address_with_program_id(owner, mint, &anchor_spl::token_2022::ID)
}

pub fn create_ata_ix(payer: &Address, owner: &Address, mint: &Address) -> Instruction {
    create_associated_token_account(payer, owner, mint, &anchor_spl::token_2022::ID)
}

pub fn anchor_ix<A: ToAccountMetas, D: InstructionData>(accounts: A, data: D) -> Instruction {
    Instruction {
        program_id: remittance_stablecoin::ID,
        accounts: accounts.to_account_metas(None),
        data: data.data(),
    }
}

/// Task 3: Read Mint state exclusively through `StateWithExtensionsOwned` (never raw unpack).
pub fn read_mint(svm: &LiteSVM, mint: &Address) -> StateWithExtensionsOwned<SplMint> {
    let acc = svm
        .get_account(mint)
        .unwrap_or_else(|| panic!("mint account {mint} not found"));
    assert_eq!(acc.owner, anchor_spl::token_2022::ID);
    StateWithExtensionsOwned::<SplMint>::unpack(acc.data).expect("StateWithExtensions::unpack mint")
}

/// Task 3: Read Token Account state exclusively through `StateWithExtensionsOwned` (never raw unpack).
pub fn read_token_account(
    svm: &LiteSVM,
    token_account: &Address,
) -> StateWithExtensionsOwned<SplTokenAccount> {
    let acc = svm
        .get_account(token_account)
        .unwrap_or_else(|| panic!("token account {token_account} not found"));
    assert_eq!(acc.owner, anchor_spl::token_2022::ID);
    StateWithExtensionsOwned::<SplTokenAccount>::unpack(acc.data)
        .expect("StateWithExtensions::unpack token account")
}

/// Create and verify a ZK ElGamal proof context state account.
/// Automatically uses a proof-data buffer account when the serialized proof exceeds
/// legacy transaction size limits (e.g. `BatchedRangeProofU256Data`).
pub fn create_proof_context_state_account<T, U>(
    svm: &mut LiteSVM,
    payer: &Keypair,
    authority: &Address,
    proof_instruction: ProofInstruction,
    proof_data: &T,
) -> Keypair
where
    T: Pod + ZkProofData<U>,
    U: Pod,
{
    let context_state_kp = Keypair::new();
    let context_state_len = size_of::<ProofContextState<U>>();
    let rent = svm.minimum_balance_for_rent_exemption(context_state_len);

    let create_ix = sys_ix::create_account(
        &payer.pubkey(),
        &context_state_kp.pubkey(),
        rent,
        context_state_len as u64,
        &ZK_ELGAMAL_PROOF_PROGRAM_ID,
    );

    let ctx_info = ContextStateInfo {
        context_state_account: &context_state_kp.pubkey(),
        context_state_authority: authority,
    };

    if size_of::<T>() <= 800 {
        let verify_ix = proof_instruction.encode_verify_proof(Some(ctx_info), proof_data);
        send_tx_ok(
            svm,
            &[create_ix, verify_ix],
            &payer.pubkey(),
            &[payer, &context_state_kp],
        );
    } else {
        let proof_bytes = bytes_of(proof_data).to_vec();
        let buffer_kp = Keypair::new();
        let buffer_rent = svm.minimum_balance_for_rent_exemption(proof_bytes.len());
        svm.set_account(
            buffer_kp.pubkey(),
            SolanaAccount {
                lamports: buffer_rent,
                data: proof_bytes,
                owner: solana_sdk_ids::system_program::id(),
                executable: false,
                rent_epoch: 0,
            },
        )
        .expect("set proof buffer account");

        let verify_ix = proof_instruction.encode_verify_proof_from_account(
            Some(ctx_info),
            &buffer_kp.pubkey(),
            0,
        );
        let cu_ix = ComputeBudgetInstruction::set_compute_unit_limit(1_000_000);
        send_tx_ok(
            svm,
            &[cu_ix, create_ix, verify_ix],
            &payer.pubkey(),
            &[payer, &context_state_kp],
        );
    }

    context_state_kp
}

pub fn close_proof_context_state(
    svm: &mut LiteSVM,
    payer: &Keypair,
    authority: &Keypair,
    context_state_account: &Address,
    destination: &Address,
) {
    let close_ix = close_context_state(
        ContextStateInfo {
            context_state_account,
            context_state_authority: &authority.pubkey(),
        },
        destination,
    );
    let mut signers = vec![payer];
    if authority.pubkey() != payer.pubkey() {
        signers.push(authority);
    }
    send_tx_ok(svm, &[close_ix], &payer.pubkey(), &signers);
}

pub use remittance_stablecoin::accounts as ix_accounts;
pub use remittance_stablecoin::instruction as ix_data;
pub use remittance_stablecoin::instructions::{
    ConfidentialInitParams, CreateMintParams, MintAccountState,
};
