use curve25519_dalek::scalar::Scalar;
use remittance_stablecoin_tests::{
    ct_proofs::{generate_transfer_with_fee_proof_data, generate_withdraw_proof_data},
    *,
};
use solana_address::Address;
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_zk_elgamal_proof_interface::instruction::ProofInstruction;
use solana_zk_sdk::{
    encryption::{
        auth_encryption::AeKey,
        derivation::derive_confidential_keys,
        elgamal::{ElGamalCiphertext, ElGamalKeypair, ElGamalPubkey},
    },
    zk_elgamal_proof_program::build_pubkey_validity_proof_data,
};
use solana_zk_sdk_pod::encryption::elgamal::PodElGamalPubkey;
use spl_token_2022_interface::{
    extension::{
        confidential_transfer::{
            instruction as ct_ix, ConfidentialTransferAccount, ConfidentialTransferMint,
            DEFAULT_MAXIMUM_PENDING_BALANCE_CREDIT_COUNTER,
        },
        confidential_transfer_fee::ConfidentialTransferFeeConfig,
        default_account_state::DefaultAccountState,
        metadata_pointer::MetadataPointer,
        mint_close_authority::MintCloseAuthority,
        permanent_delegate::PermanentDelegate,
        transfer_fee::{TransferFeeAmount, TransferFeeConfig},
        BaseStateWithExtensions, ExtensionType,
    },
    instruction::{burn_checked, reallocate},
    state::AccountState,
};
use spl_token_confidential_transfer_proof_extraction::instruction::ProofLocation;
use spl_token_metadata_interface::state::TokenMetadata;

fn default_mint_params(
    kyc_authority: Address,
    seizure_authority: Address,
    fee_authority: Address,
    ct_authority: Address,
) -> CreateMintParams {
    CreateMintParams {
        decimals: 6,
        transfer_fee_basis_points: 50, // 0.50%
        maximum_fee: 1_000_000,        // 1.00 RUSD cap
        name: "RemitUSD".to_string(),
        symbol: "RUSD".to_string(),
        uri: "https://remit.example/rusd.json".to_string(),
        kyc_authority,
        seizure_authority,
        fee_authority,
        ct_authority,
    }
}

fn decrypt_pending_and_available(
    ct_ext: &ConfidentialTransferAccount,
    elgamal: &ElGamalKeypair,
    aes: &AeKey,
) -> (u64, u64) {
    let lo_ct: ElGamalCiphertext = ct_ext
        .pending_balance_lo
        .try_into()
        .expect("pending_balance_lo");
    let hi_ct: ElGamalCiphertext = ct_ext
        .pending_balance_hi
        .try_into()
        .expect("pending_balance_hi");
    // Combine lo + 2^16 * hi homomorphically before decrypting: when TransferWithFee
    // subtracts fee_lo > transfer_lo, pending_balance_lo alone can be negative mod l,
    // whereas the combined pending balance is always non-negative.
    let combined_pending = lo_ct + hi_ct * Scalar::from(1_u64 << 16);
    let pending = combined_pending
        .decrypt_u32(elgamal.secret())
        .expect("decrypt combined pending");

    let avail_ae = ct_ext
        .decryptable_available_balance
        .try_into()
        .expect("decryptable_available_balance");
    let available = aes.decrypt(&avail_ae).expect("decrypt available");
    (pending, available)
}

#[test]
fn test_mint_v1_remittance_lifecycle() {
    let mut svm = setup_svm();

    let issuer = Keypair::new();
    let kyc_authority = Keypair::new();
    let seizure_authority = Keypair::new();
    let fee_authority = Keypair::new();
    let ct_authority = Keypair::new();
    let alice = Keypair::new();
    let bob = Keypair::new();
    let charlie = Keypair::new();
    let dave = Keypair::new();
    let mint = Keypair::new();

    for kp in [
        &issuer,
        &kyc_authority,
        &fee_authority,
        &alice,
        &bob,
        &charlie,
    ] {
        airdrop(&mut svm, &kp.pubkey(), 10_000_000_000);
    }

    let (config_pda, _) = derive_config_pda(&mint.pubkey());
    let params = default_mint_params(
        kyc_authority.pubkey(),
        seizure_authority.pubkey(),
        fee_authority.pubkey(),
        ct_authority.pubkey(),
    );

    // Task 1: Create Mint v1 with stacked extensions ordered before InitializeMint2.
    let create_ix = anchor_ix(
        ix_accounts::CreateMint {
            issuer: issuer.pubkey(),
            mint: mint.pubkey(),
            config: config_pda,
            token_program: anchor_spl::token_2022::ID,
            system_program: solana_sdk_ids::system_program::id(),
        },
        ix_data::CreateMintV1 { params },
    );
    send_tx_ok(&mut svm, &[create_ix], &issuer.pubkey(), &[&issuer, &mint]);

    // Task 3: Inspect mint exclusively through StateWithExtensions.
    let mint_state = read_mint(&svm, &mint.pubkey());
    assert_eq!(mint_state.base.decimals, 6);
    assert_eq!(mint_state.base.supply, 0);

    let fee_cfg = mint_state
        .get_extension::<TransferFeeConfig>()
        .expect("TransferFeeConfig");
    let epoch_fee = fee_cfg.get_epoch_fee(0);
    assert_eq!(u16::from(epoch_fee.transfer_fee_basis_points), 50);
    assert_eq!(u64::from(epoch_fee.maximum_fee), 1_000_000);

    let metadata_ptr = mint_state
        .get_extension::<MetadataPointer>()
        .expect("MetadataPointer");
    assert_eq!(
        Option::<Address>::from(metadata_ptr.metadata_address),
        Some(mint.pubkey())
    );

    let metadata = mint_state
        .get_variable_len_extension::<TokenMetadata>()
        .expect("TokenMetadata");
    assert_eq!(metadata.name, "RemitUSD");
    assert_eq!(metadata.symbol, "RUSD");
    assert_eq!(metadata.uri, "https://remit.example/rusd.json");

    let default_state = mint_state
        .get_extension::<DefaultAccountState>()
        .expect("DefaultAccountState");
    assert_eq!(default_state.state, AccountState::Frozen as u8);

    let close_auth = mint_state
        .get_extension::<MintCloseAuthority>()
        .expect("MintCloseAuthority");
    assert_eq!(
        Option::<Address>::from(close_auth.close_authority),
        Some(config_pda)
    );

    let inspect_ix = anchor_ix(
        ix_accounts::InspectMintState {
            mint: mint.pubkey(),
        },
        ix_data::InspectMintState {},
    );
    send_tx_ok(&mut svm, &[inspect_ix], &issuer.pubkey(), &[&issuer]);

    // Create ATAs for Alice, Bob, and FeeVault: all start Frozen due to DefaultAccountState.
    let alice_ata = derive_ata(&alice.pubkey(), &mint.pubkey());
    let bob_ata = derive_ata(&bob.pubkey(), &mint.pubkey());
    let fee_vault_ata = derive_ata(&fee_authority.pubkey(), &mint.pubkey());
    send_tx_ok(
        &mut svm,
        &[
            create_ata_ix(&issuer.pubkey(), &alice.pubkey(), &mint.pubkey()),
            create_ata_ix(&issuer.pubkey(), &bob.pubkey(), &mint.pubkey()),
            create_ata_ix(&issuer.pubkey(), &fee_authority.pubkey(), &mint.pubkey()),
        ],
        &issuer.pubkey(),
        &[&issuer],
    );
    assert_eq!(
        read_token_account(&svm, &alice_ata).base.state,
        AccountState::Frozen
    );

    // Minting to a frozen ATA must fail.
    let mint_frozen_ix = anchor_ix(
        ix_accounts::MintTokens {
            issuer: issuer.pubkey(),
            config: config_pda,
            mint: mint.pubkey(),
            destination: alice_ata,
            token_program: anchor_spl::token_2022::ID,
        },
        ix_data::MintTo { amount: 10_000_000 },
    );
    assert!(send_tx(&mut svm, &[mint_frozen_ix], &issuer.pubkey(), &[&issuer]).is_err());

    // Non-KYC authority cannot thaw.
    let bad_thaw_ix = anchor_ix(
        ix_accounts::ThawKycAccount {
            kyc_authority: alice.pubkey(),
            config: config_pda,
            mint: mint.pubkey(),
            token_account: alice_ata,
            token_program: anchor_spl::token_2022::ID,
        },
        ix_data::ThawKycAccount {},
    );
    assert!(send_tx(&mut svm, &[bad_thaw_ix], &alice.pubkey(), &[&alice]).is_err());

    // Task 4: KYC authority thaws Alice, Bob, and FeeVault individually.
    for acc in [alice_ata, bob_ata, fee_vault_ata] {
        let thaw_ix = anchor_ix(
            ix_accounts::ThawKycAccount {
                kyc_authority: kyc_authority.pubkey(),
                config: config_pda,
                mint: mint.pubkey(),
                token_account: acc,
                token_program: anchor_spl::token_2022::ID,
            },
            ix_data::ThawKycAccount {},
        );
        send_tx_ok(
            &mut svm,
            &[thaw_ix],
            &kyc_authority.pubkey(),
            &[&kyc_authority],
        );
    }

    // Mint DefaultAccountState must STILL be Frozen: Charlie's newly created ATA starts Frozen.
    let charlie_ata = derive_ata(&charlie.pubkey(), &mint.pubkey());
    send_tx_ok(
        &mut svm,
        &[create_ata_ix(
            &issuer.pubkey(),
            &charlie.pubkey(),
            &mint.pubkey(),
        )],
        &issuer.pubkey(),
        &[&issuer],
    );
    assert_eq!(
        read_token_account(&svm, &charlie_ata).base.state,
        AccountState::Frozen
    );
    assert_eq!(
        read_mint(&svm, &mint.pubkey())
            .get_extension::<DefaultAccountState>()
            .unwrap()
            .state,
        AccountState::Frozen as u8
    );

    // Separate mint-level DefaultAccountState change affects future accounts (Dave), then restore Frozen.
    let update_default_ix = anchor_ix(
        ix_accounts::UpdateDefaultState {
            kyc_authority: kyc_authority.pubkey(),
            config: config_pda,
            mint: mint.pubkey(),
            token_program: anchor_spl::token_2022::ID,
        },
        ix_data::UpdateDefaultState {
            new_state: MintAccountState::Initialized,
        },
    );
    send_tx_ok(
        &mut svm,
        &[update_default_ix],
        &kyc_authority.pubkey(),
        &[&kyc_authority],
    );
    let dave_ata = derive_ata(&dave.pubkey(), &mint.pubkey());
    send_tx_ok(
        &mut svm,
        &[create_ata_ix(&issuer.pubkey(), &dave.pubkey(), &mint.pubkey())],
        &issuer.pubkey(),
        &[&issuer],
    );
    assert_eq!(
        read_token_account(&svm, &dave_ata).base.state,
        AccountState::Initialized
    );
    let restore_frozen_ix = anchor_ix(
        ix_accounts::UpdateDefaultState {
            kyc_authority: kyc_authority.pubkey(),
            config: config_pda,
            mint: mint.pubkey(),
            token_program: anchor_spl::token_2022::ID,
        },
        ix_data::UpdateDefaultState {
            new_state: MintAccountState::Frozen,
        },
    );
    send_tx_ok(
        &mut svm,
        &[restore_frozen_ix],
        &kyc_authority.pubkey(),
        &[&kyc_authority],
    );

    // Mint 100 RUSD (100_000_000) to Alice.
    let mint_to_alice = anchor_ix(
        ix_accounts::MintTokens {
            issuer: issuer.pubkey(),
            config: config_pda,
            mint: mint.pubkey(),
            destination: alice_ata,
            token_program: anchor_spl::token_2022::ID,
        },
        ix_data::MintTo {
            amount: 100_000_000,
        },
    );
    send_tx_ok(&mut svm, &[mint_to_alice], &issuer.pubkey(), &[&issuer]);

    // Task 2: Transfer 50 RUSD from Alice to Bob using `transfer_checked_with_fee` + `calculate_epoch_fee`.
    let transfer_ix = anchor_ix(
        ix_accounts::TransferWithFee {
            authority: alice.pubkey(),
            source: alice_ata,
            mint: mint.pubkey(),
            destination: bob_ata,
            token_program: anchor_spl::token_2022::ID,
        },
        ix_data::TransferWithFee { amount: 50_000_000 },
    );
    send_tx_ok(&mut svm, &[transfer_ix], &alice.pubkey(), &[&alice]);

    let alice_state = read_token_account(&svm, &alice_ata);
    let bob_state = read_token_account(&svm, &bob_ata);
    assert_eq!(alice_state.base.amount, 50_000_000);
    assert_eq!(bob_state.base.amount, 49_750_000);
    let bob_fee_ext = bob_state
        .get_extension::<TransferFeeAmount>()
        .expect("TransferFeeAmount");
    assert_eq!(u64::from(bob_fee_ext.withheld_amount), 250_000);

    // Harvest withheld fees from Bob to Mint, then withdraw to Issuer FeeVault.
    let mut harvest_ix = anchor_ix(
        ix_accounts::HarvestWithheldTokens {
            mint: mint.pubkey(),
            token_program: anchor_spl::token_2022::ID,
        },
        ix_data::HarvestWithheldTokens {},
    );
    harvest_ix
        .accounts
        .push(anchor_lang::prelude::AccountMeta::new(bob_ata, false));
    send_tx_ok(&mut svm, &[harvest_ix], &issuer.pubkey(), &[&issuer]);

    let withdraw_ix = anchor_ix(
        ix_accounts::WithdrawWithheldTokens {
            fee_authority: fee_authority.pubkey(),
            config: config_pda,
            mint: mint.pubkey(),
            fee_destination: fee_vault_ata,
            token_program: anchor_spl::token_2022::ID,
        },
        ix_data::WithdrawWithheldTokens {},
    );
    send_tx_ok(
        &mut svm,
        &[withdraw_ix],
        &fee_authority.pubkey(),
        &[&fee_authority],
    );
    assert_eq!(
        read_token_account(&svm, &fee_vault_ata).base.amount,
        250_000
    );

    // Decommission: cannot close mint while supply > 0.
    let close_nonzero_ix = anchor_ix(
        ix_accounts::CloseMint {
            issuer: issuer.pubkey(),
            config: config_pda,
            mint: mint.pubkey(),
            lamport_destination: issuer.pubkey(),
            token_program: anchor_spl::token_2022::ID,
        },
        ix_data::CloseMint {},
    );
    assert!(send_tx(&mut svm, &[close_nonzero_ix], &issuer.pubkey(), &[&issuer]).is_err());

    // Burn all supply and close the mint.
    let burn_alice = burn_checked(
        &anchor_spl::token_2022::ID,
        &alice_ata,
        &mint.pubkey(),
        &alice.pubkey(),
        &[],
        50_000_000,
        6,
    )
    .unwrap();
    let burn_bob = burn_checked(
        &anchor_spl::token_2022::ID,
        &bob_ata,
        &mint.pubkey(),
        &bob.pubkey(),
        &[],
        49_750_000,
        6,
    )
    .unwrap();
    let burn_fee = burn_checked(
        &anchor_spl::token_2022::ID,
        &fee_vault_ata,
        &mint.pubkey(),
        &fee_authority.pubkey(),
        &[],
        250_000,
        6,
    )
    .unwrap();
    send_tx_ok(
        &mut svm,
        &[burn_alice, burn_bob, burn_fee],
        &issuer.pubkey(),
        &[&issuer, &alice, &bob, &fee_authority],
    );
    assert_eq!(read_mint(&svm, &mint.pubkey()).base.supply, 0);

    let close_ok_ix = anchor_ix(
        ix_accounts::CloseMint {
            issuer: issuer.pubkey(),
            config: config_pda,
            mint: mint.pubkey(),
            lamport_destination: issuer.pubkey(),
            token_program: anchor_spl::token_2022::ID,
        },
        ix_data::CloseMint {},
    );
    send_tx_ok(&mut svm, &[close_ok_ix], &issuer.pubkey(), &[&issuer]);
    let closed_mint = svm.get_account(&mint.pubkey());
    assert!(closed_mint.is_none() || closed_mint.unwrap().data.is_empty());
}

#[test]
fn test_mint_v2_confidential_lifecycle_and_seizure_gap() {
    let mut svm = setup_svm();

    let issuer = Keypair::new();
    let kyc_authority = Keypair::new();
    let seizure_authority = Keypair::new();
    let fee_authority = Keypair::new();
    let ct_authority = Keypair::new();
    let treasury_owner = Keypair::new();
    let relayer = Keypair::new();
    let alice = Keypair::new();
    let bob = Keypair::new();
    let mint_v2 = Keypair::new();

    for kp in [
        &issuer,
        &kyc_authority,
        &seizure_authority,
        &fee_authority,
        &ct_authority,
        &relayer,
        &alice,
        &bob,
    ] {
        airdrop(&mut svm, &kp.pubkey(), 20_000_000_000);
    }

    let auditor_elgamal = ElGamalKeypair::new_rand();
    let withdraw_fee_elgamal = ElGamalKeypair::new_rand();
    let auditor_pod: PodElGamalPubkey = (*auditor_elgamal.pubkey()).into();
    let withdraw_fee_pod: PodElGamalPubkey = (*withdraw_fee_elgamal.pubkey()).into();

    let (config_pda, _) = derive_config_pda(&mint_v2.pubkey());
    let params = default_mint_params(
        kyc_authority.pubkey(),
        seizure_authority.pubkey(),
        fee_authority.pubkey(),
        ct_authority.pubkey(),
    );
    let confidential = ConfidentialInitParams {
        auditor_elgamal_pubkey: Some(bytemuck::cast(auditor_pod)),
        withdraw_fee_elgamal_pubkey: bytemuck::cast(withdraw_fee_pod),
    };

    // Task 5: Re-issue Mint v2 with PermanentDelegate + ConfidentialTransferMint (approve_policy = manual)
    // + ConfidentialTransferFeeConfig, carrying forward all v1 extensions.
    let create_v2_ix = anchor_ix(
        ix_accounts::CreateMint {
            issuer: issuer.pubkey(),
            mint: mint_v2.pubkey(),
            config: config_pda,
            token_program: anchor_spl::token_2022::ID,
            system_program: solana_sdk_ids::system_program::id(),
        },
        ix_data::CreateMintV2 {
            params,
            confidential,
        },
    );
    send_tx_ok(
        &mut svm,
        &[create_v2_ix],
        &issuer.pubkey(),
        &[&issuer, &mint_v2],
    );

    // Task 3: Verify Mint v2 state exclusively via StateWithExtensions.
    let mint_state = read_mint(&svm, &mint_v2.pubkey());
    let pd = mint_state
        .get_extension::<PermanentDelegate>()
        .expect("PermanentDelegate");
    assert_eq!(Option::<Address>::from(pd.delegate), Some(config_pda));

    let ct_mint = mint_state
        .get_extension::<ConfidentialTransferMint>()
        .expect("ConfidentialTransferMint");
    assert_eq!(Option::<Address>::from(ct_mint.authority), Some(config_pda));
    assert!(!bool::from(ct_mint.auto_approve_new_accounts));
    let _ctf_mint = mint_state
        .get_extension::<ConfidentialTransferFeeConfig>()
        .expect("ConfidentialTransferFeeConfig");

    // Task 6: Anyone (relayer) can create Alice, Bob, and Treasury ATAs; all start Frozen.
    let alice_ata = derive_ata(&alice.pubkey(), &mint_v2.pubkey());
    let bob_ata = derive_ata(&bob.pubkey(), &mint_v2.pubkey());
    let treasury_ata = derive_ata(&treasury_owner.pubkey(), &mint_v2.pubkey());
    send_tx_ok(
        &mut svm,
        &[
            create_ata_ix(&relayer.pubkey(), &alice.pubkey(), &mint_v2.pubkey()),
            create_ata_ix(&relayer.pubkey(), &bob.pubkey(), &mint_v2.pubkey()),
            create_ata_ix(
                &relayer.pubkey(),
                &treasury_owner.pubkey(),
                &mint_v2.pubkey(),
            ),
        ],
        &relayer.pubkey(),
        &[&relayer],
    );

    // KYC authority thaws Alice, Bob, and Treasury ATAs.
    for acc in [alice_ata, bob_ata, treasury_ata] {
        let thaw_ix = anchor_ix(
            ix_accounts::ThawKycAccount {
                kyc_authority: kyc_authority.pubkey(),
                config: config_pda,
                mint: mint_v2.pubkey(),
                token_account: acc,
                token_program: anchor_spl::token_2022::ID,
            },
            ix_data::ThawKycAccount {},
        );
        send_tx_ok(
            &mut svm,
            &[thaw_ix],
            &kyc_authority.pubkey(),
            &[&kyc_authority],
        );
    }

    // Derive owner-specific ElGamal & AES keys for Alice and Bob.
    let (alice_elgamal, alice_aes) =
        derive_confidential_keys(&alice, alice_ata.as_ref()).expect("alice keys");
    let (bob_elgamal, bob_aes) =
        derive_confidential_keys(&bob, bob_ata.as_ref()).expect("bob keys");

    // Task 6: ConfigureAccount MUST be owner-only (relayer cannot configure Alice's ATA).
    let (fake_elgamal, fake_aes) =
        derive_confidential_keys(&relayer, alice_ata.as_ref()).expect("relayer keys");
    let fake_proof = build_pubkey_validity_proof_data(&fake_elgamal).unwrap();
    let bad_reallocate = reallocate(
        &anchor_spl::token_2022::ID,
        &alice_ata,
        &relayer.pubkey(),
        &relayer.pubkey(),
        &[],
        &[
            ExtensionType::ConfidentialTransferAccount,
            ExtensionType::ConfidentialTransferFeeAmount,
        ],
    )
    .unwrap();
    let mut bad_cfg_ixs = vec![bad_reallocate];
    bad_cfg_ixs.extend(
        ct_ix::configure_account(
            &anchor_spl::token_2022::ID,
            &alice_ata,
            &mint_v2.pubkey(),
            &fake_aes.encrypt(0).into(),
            DEFAULT_MAXIMUM_PENDING_BALANCE_CREDIT_COUNTER,
            &relayer.pubkey(),
            &[],
            ProofLocation::InstructionOffset(1.try_into().unwrap(), &fake_proof),
        )
        .unwrap(),
    );
    assert!(send_tx(&mut svm, &bad_cfg_ixs, &relayer.pubkey(), &[&relayer]).is_err());

    // Owner configures Alice's and Bob's accounts for confidential transfers.
    for (owner, ata, elgamal, aes) in [
        (&alice, alice_ata, &alice_elgamal, &alice_aes),
        (&bob, bob_ata, &bob_elgamal, &bob_aes),
    ] {
        let proof = build_pubkey_validity_proof_data(elgamal).unwrap();
        let realloc_ix = reallocate(
            &anchor_spl::token_2022::ID,
            &ata,
            &owner.pubkey(),
            &owner.pubkey(),
            &[],
            &[
                ExtensionType::ConfidentialTransferAccount,
                ExtensionType::ConfidentialTransferFeeAmount,
            ],
        )
        .unwrap();
        let mut cfg_ixs = vec![realloc_ix];
        cfg_ixs.extend(
            ct_ix::configure_account(
                &anchor_spl::token_2022::ID,
                &ata,
                &mint_v2.pubkey(),
                &aes.encrypt(0).into(),
                DEFAULT_MAXIMUM_PENDING_BALANCE_CREDIT_COUNTER,
                &owner.pubkey(),
                &[],
                ProofLocation::InstructionOffset(1.try_into().unwrap(), &proof),
            )
            .unwrap(),
        );
        send_tx_ok(&mut svm, &cfg_ixs, &owner.pubkey(), &[owner]);
    }

    // Mint 100 RUSD to Alice's public balance.
    let mint_to_alice = anchor_ix(
        ix_accounts::MintTokens {
            issuer: issuer.pubkey(),
            config: config_pda,
            mint: mint_v2.pubkey(),
            destination: alice_ata,
            token_program: anchor_spl::token_2022::ID,
        },
        ix_data::MintTo {
            amount: 100_000_000,
        },
    );
    send_tx_ok(&mut svm, &[mint_to_alice], &issuer.pubkey(), &[&issuer]);

    // Because `approve_policy = manual`, newly configured account is NOT approved yet.
    assert!(!bool::from(
        read_token_account(&svm, &alice_ata)
            .get_extension::<ConfidentialTransferAccount>()
            .unwrap()
            .approved
    ));

    // Deposit must FAIL before manual approval by `ct_authority`.
    let deposit_before_approve = ct_ix::deposit(
        &anchor_spl::token_2022::ID,
        &alice_ata,
        &mint_v2.pubkey(),
        60_000_000,
        6,
        &alice.pubkey(),
        &[],
    )
    .unwrap();
    assert!(send_tx(&mut svm, &[deposit_before_approve], &alice.pubkey(), &[&alice]).is_err());

    // `ct_authority` manually approves both Alice and Bob.
    for acc in [alice_ata, bob_ata] {
        let approve_ix = anchor_ix(
            ix_accounts::ApproveConfidentialAccount {
                ct_authority: ct_authority.pubkey(),
                config: config_pda,
                mint: mint_v2.pubkey(),
                token_account: acc,
                token_program: anchor_spl::token_2022::ID,
            },
            ix_data::ApproveConfidentialAccount {},
        );
        send_tx_ok(
            &mut svm,
            &[approve_ix],
            &ct_authority.pubkey(),
            &[&ct_authority],
        );
    }

    // Task 6: DepositConfidentialTokens (60 RUSD from Alice public -> pending).
    let deposit_ix = ct_ix::deposit(
        &anchor_spl::token_2022::ID,
        &alice_ata,
        &mint_v2.pubkey(),
        60_000_000,
        6,
        &alice.pubkey(),
        &[],
    )
    .unwrap();
    send_tx_ok(&mut svm, &[deposit_ix], &alice.pubkey(), &[&alice]);

    let alice_acc = read_token_account(&svm, &alice_ata);
    assert_eq!(alice_acc.base.amount, 40_000_000);
    let alice_ct = alice_acc
        .get_extension::<ConfidentialTransferAccount>()
        .unwrap();
    let (pending, avail) = decrypt_pending_and_available(alice_ct, &alice_elgamal, &alice_aes);
    assert_eq!(pending, 60_000_000);
    assert_eq!(avail, 0);

    // Task 6: Verify WithdrawConfidentialTokens cannot succeed BEFORE ApplyPendingBalance
    // (available balance is still 0, while 60 RUSD sits in pending balance).
    let alice_avail_ct: ElGamalCiphertext = alice_ct.available_balance.try_into().unwrap();
    assert!(
        generate_withdraw_proof_data(&alice_avail_ct, avail, 10_000_000, &alice_elgamal).is_err()
    );
    let zero_withdraw_proof =
        generate_withdraw_proof_data(&alice_avail_ct, 0, 0, &alice_elgamal).unwrap();
    let bad_withdraw_ixs = ct_ix::withdraw(
        &anchor_spl::token_2022::ID,
        &alice_ata,
        &mint_v2.pubkey(),
        10_000_000,
        6,
        &alice_aes.encrypt(0).into(),
        &alice.pubkey(),
        &[],
        ProofLocation::InstructionOffset(
            1.try_into().unwrap(),
            &zero_withdraw_proof.equality_proof_data,
        ),
        ProofLocation::InstructionOffset(
            2.try_into().unwrap(),
            &zero_withdraw_proof.range_proof_data,
        ),
    )
    .unwrap();
    assert!(send_tx(&mut svm, &bad_withdraw_ixs, &alice.pubkey(), &[&alice]).is_err());

    // Task 6: ApplyPendingBalance moves Alice's 60 RUSD from pending -> available.
    let apply_alice_ix = ct_ix::apply_pending_balance(
        &anchor_spl::token_2022::ID,
        &alice_ata,
        u64::from(alice_ct.pending_balance_credit_counter),
        &alice_aes.encrypt(60_000_000).into(),
        &alice.pubkey(),
        &[],
    )
    .unwrap();
    send_tx_ok(&mut svm, &[apply_alice_ix], &alice.pubkey(), &[&alice]);

    let alice_acc = read_token_account(&svm, &alice_ata);
    let alice_ct = alice_acc
        .get_extension::<ConfidentialTransferAccount>()
        .unwrap();
    let (pending, avail) = decrypt_pending_and_available(alice_ct, &alice_elgamal, &alice_aes);
    assert_eq!(pending, 0);
    assert_eq!(avail, 60_000_000);

    // Task 6: Confidential Transfer of 20 RUSD from Alice to Bob (with 50 bps fee = 100_000, net = 19_900_000).
    let mint_v2_state = read_mint(&svm, &mint_v2.pubkey());
    let fee_cfg = mint_v2_state.get_extension::<TransferFeeConfig>().unwrap();
    let epoch_fee = fee_cfg.get_epoch_fee(0);
    let ct_mint_ext = mint_v2_state
        .get_extension::<ConfidentialTransferMint>()
        .unwrap();
    let auditor_pk: Option<ElGamalPubkey> =
        Option::<PodElGamalPubkey>::from(ct_mint_ext.auditor_elgamal_pubkey)
            .map(|p| p.try_into().unwrap());
    let ctf_ext = mint_v2_state
        .get_extension::<ConfidentialTransferFeeConfig>()
        .unwrap();
    let withdraw_fee_pk: ElGamalPubkey = ctf_ext
        .withdraw_withheld_authority_elgamal_pubkey
        .try_into()
        .unwrap();

    let transfer_amount = 20_000_000u64;
    let current_avail_ct: ElGamalCiphertext = alice_ct.available_balance.try_into().unwrap();
    let proof_data = generate_transfer_with_fee_proof_data(
        &current_avail_ct,
        &alice_ct.decryptable_available_balance.try_into().unwrap(),
        transfer_amount,
        &alice_elgamal,
        &alice_aes,
        bob_elgamal.pubkey(),
        auditor_pk.as_ref(),
        &withdraw_fee_pk,
        u16::from(epoch_fee.transfer_fee_basis_points),
        u64::from(epoch_fee.maximum_fee),
    )
    .expect("generate transfer_with_fee proofs");

    // Verify regulator auditor can decrypt the transfer amount (auditor sees amount, not balances).
    let aud_lo: ElGamalCiphertext = proof_data.auditor_ciphertext_lo.try_into().unwrap();
    let aud_hi: ElGamalCiphertext = proof_data.auditor_ciphertext_hi.try_into().unwrap();
    let audited_amount = aud_lo.decrypt_u32(auditor_elgamal.secret()).unwrap()
        + (aud_hi.decrypt_u32(auditor_elgamal.secret()).unwrap() << 16);
    assert_eq!(audited_amount, transfer_amount);

    // Create the 5 ZK ElGamal Proof context state accounts.
    let eq_ctx = create_proof_context_state_account(
        &mut svm,
        &alice,
        &alice.pubkey(),
        ProofInstruction::VerifyCiphertextCommitmentEquality,
        &proof_data.equality_proof_data,
    );
    let tx_cv_ctx = create_proof_context_state_account(
        &mut svm,
        &alice,
        &alice.pubkey(),
        ProofInstruction::VerifyBatchedGroupedCiphertext3HandlesValidity,
        &proof_data.transfer_amount_validity_proof_data,
    );
    let pct_ctx = create_proof_context_state_account(
        &mut svm,
        &alice,
        &alice.pubkey(),
        ProofInstruction::VerifyPercentageWithCap,
        &proof_data.percentage_with_cap_proof_data,
    );
    let fee_cv_ctx = create_proof_context_state_account(
        &mut svm,
        &alice,
        &alice.pubkey(),
        ProofInstruction::VerifyBatchedGroupedCiphertext2HandlesValidity,
        &proof_data.fee_validity_proof_data,
    );
    let range_ctx = create_proof_context_state_account(
        &mut svm,
        &alice,
        &alice.pubkey(),
        ProofInstruction::VerifyBatchedRangeProofU256,
        &proof_data.range_proof_data,
    );

    let new_alice_decryptable = alice_aes.encrypt(60_000_000 - transfer_amount);
    let ct_transfer_ixs = ct_ix::transfer_with_fee(
        &anchor_spl::token_2022::ID,
        &alice_ata,
        &mint_v2.pubkey(),
        &bob_ata,
        &new_alice_decryptable.into(),
        &proof_data.auditor_ciphertext_lo,
        &proof_data.auditor_ciphertext_hi,
        &alice.pubkey(),
        &[],
        ProofLocation::ContextStateAccount(&eq_ctx.pubkey()),
        ProofLocation::ContextStateAccount(&tx_cv_ctx.pubkey()),
        ProofLocation::ContextStateAccount(&pct_ctx.pubkey()),
        ProofLocation::ContextStateAccount(&fee_cv_ctx.pubkey()),
        ProofLocation::ContextStateAccount(&range_ctx.pubkey()),
    )
    .unwrap();
    send_tx_ok(&mut svm, &ct_transfer_ixs, &alice.pubkey(), &[&alice]);

    for ctx_kp in [&eq_ctx, &tx_cv_ctx, &pct_ctx, &fee_cv_ctx, &range_ctx] {
        close_proof_context_state(&mut svm, &alice, &alice, &ctx_kp.pubkey(), &alice.pubkey());
    }

    let alice_after_ct = read_token_account(&svm, &alice_ata);
    let (_, alice_avail_after) = decrypt_pending_and_available(
        alice_after_ct
            .get_extension::<ConfidentialTransferAccount>()
            .unwrap(),
        &alice_elgamal,
        &alice_aes,
    );
    assert_eq!(alice_avail_after, 40_000_000);

    let bob_acc = read_token_account(&svm, &bob_ata);
    let bob_ct = bob_acc
        .get_extension::<ConfidentialTransferAccount>()
        .unwrap();
    let (bob_pending, bob_avail) = decrypt_pending_and_available(bob_ct, &bob_elgamal, &bob_aes);
    assert_eq!(bob_pending, 19_900_000);
    assert_eq!(bob_avail, 0);

    // Bob must ApplyPendingBalance BEFORE WithdrawConfidentialTokens.
    let bob_apply_ix = ct_ix::apply_pending_balance(
        &anchor_spl::token_2022::ID,
        &bob_ata,
        u64::from(bob_ct.pending_balance_credit_counter),
        &bob_aes.encrypt(19_900_000).into(),
        &bob.pubkey(),
        &[],
    )
    .unwrap();
    send_tx_ok(&mut svm, &[bob_apply_ix], &bob.pubkey(), &[&bob]);

    // Task 6: Bob executes WithdrawConfidentialTokens (10 RUSD -> Bob's public balance).
    let bob_acc = read_token_account(&svm, &bob_ata);
    let bob_ct = bob_acc
        .get_extension::<ConfidentialTransferAccount>()
        .unwrap();
    let bob_avail_ct: ElGamalCiphertext = bob_ct.available_balance.try_into().unwrap();
    let withdraw_amount = 10_000_000u64;
    let w_proof =
        generate_withdraw_proof_data(&bob_avail_ct, 19_900_000, withdraw_amount, &bob_elgamal)
            .unwrap();
    let w_eq_ctx = create_proof_context_state_account(
        &mut svm,
        &bob,
        &bob.pubkey(),
        ProofInstruction::VerifyCiphertextCommitmentEquality,
        &w_proof.equality_proof_data,
    );
    let w_range_ctx = create_proof_context_state_account(
        &mut svm,
        &bob,
        &bob.pubkey(),
        ProofInstruction::VerifyBatchedRangeProofU64,
        &w_proof.range_proof_data,
    );
    let withdraw_ixs = ct_ix::withdraw(
        &anchor_spl::token_2022::ID,
        &bob_ata,
        &mint_v2.pubkey(),
        withdraw_amount,
        6,
        &bob_aes.encrypt(19_900_000 - withdraw_amount).into(),
        &bob.pubkey(),
        &[],
        ProofLocation::ContextStateAccount(&w_eq_ctx.pubkey()),
        ProofLocation::ContextStateAccount(&w_range_ctx.pubkey()),
    )
    .unwrap();
    send_tx_ok(&mut svm, &withdraw_ixs, &bob.pubkey(), &[&bob]);
    close_proof_context_state(&mut svm, &bob, &bob, &w_eq_ctx.pubkey(), &bob.pubkey());
    close_proof_context_state(&mut svm, &bob, &bob, &w_range_ctx.pubkey(), &bob.pubkey());

    let bob_final = read_token_account(&svm, &bob_ata);
    assert_eq!(bob_final.base.amount, 10_000_000);
    let (_, bob_avail_final) = decrypt_pending_and_available(
        bob_final
            .get_extension::<ConfidentialTransferAccount>()
            .unwrap(),
        &bob_elgamal,
        &bob_aes,
    );
    assert_eq!(bob_avail_final, 9_900_000);

    // Task 5 Gap Demonstration:
    // Alice is sanctioned. PermanentDelegate seizes her 40 RUSD PUBLIC balance...
    let seize_ix = anchor_ix(
        ix_accounts::SeizePublicFunds {
            seizure_authority: seizure_authority.pubkey(),
            config: config_pda,
            mint: mint_v2.pubkey(),
            sanctioned_account: alice_ata,
            treasury_account: treasury_ata,
            token_program: anchor_spl::token_2022::ID,
        },
        ix_data::SeizePublicFunds { amount: 40_000_000 },
    );
    send_tx_ok(
        &mut svm,
        &[seize_ix],
        &seizure_authority.pubkey(),
        &[&seizure_authority],
    );
    assert_eq!(read_token_account(&svm, &alice_ata).base.amount, 0);
    assert_eq!(
        read_token_account(&svm, &treasury_ata).base.amount,
        39_800_000
    );

    // ...but PermanentDelegate CANNOT seize Alice's remaining 40 RUSD CONFIDENTIAL balance!
    let seize_confidential_attempt = anchor_ix(
        ix_accounts::SeizePublicFunds {
            seizure_authority: seizure_authority.pubkey(),
            config: config_pda,
            mint: mint_v2.pubkey(),
            sanctioned_account: alice_ata,
            treasury_account: treasury_ata,
            token_program: anchor_spl::token_2022::ID,
        },
        ix_data::SeizePublicFunds { amount: 1 },
    );
    assert!(send_tx(
        &mut svm,
        &[seize_confidential_attempt],
        &seizure_authority.pubkey(),
        &[&seizure_authority]
    )
    .is_err());

    // Seizure authority can freeze the sanctioned wallet so confidential funds cannot be moved.
    let freeze_ix = anchor_ix(
        ix_accounts::FreezeComplianceAccount {
            authority: seizure_authority.pubkey(),
            config: config_pda,
            mint: mint_v2.pubkey(),
            token_account: alice_ata,
            token_program: anchor_spl::token_2022::ID,
        },
        ix_data::FreezeComplianceAccount {},
    );
    send_tx_ok(
        &mut svm,
        &[freeze_ix],
        &seizure_authority.pubkey(),
        &[&seizure_authority],
    );
    assert_eq!(
        read_token_account(&svm, &alice_ata).base.state,
        AccountState::Frozen
    );
}
