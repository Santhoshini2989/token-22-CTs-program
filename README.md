# Remittance Stablecoin (Token-2022 + Anchor)

An Anchor `1.1.2` + Token-2022 remittance stablecoin implementation demonstrating stacked mint extensions, epoch-aware transfer fees, KYC account gating, on-chain metadata, mint decommissioning, and re-issuance with `PermanentDelegate` and `ConfidentialTransfers`.

## Architecture

- **On-chain Anchor Program** ([programs/remittance_stablecoin/src/lib.rs](programs/remittance_stablecoin/src/lib.rs))
  - **`StablecoinConfig` PDA** (`seeds = [b"stablecoin_config", mint]`): Holds separated role pubkeys (`issuer`, `kyc_authority`, `seizure_authority`, `fee_authority`, `ct_authority`) and acts as the Token-2022 authority/delegate for CPIs.
  - **`create_mint_v1`**: Sizes the mint via `ExtensionType::try_calculate_account_len`, initializes `TransferFeeConfig`, `MetadataPointer` (self-pointing to the mint), `DefaultAccountState` (`Frozen`), and `MintCloseAuthority` **before** `InitializeMint2`, then initializes on-chain `TokenMetadata`.
  - **`create_mint_v2`**: Re-issues the mint carrying forward all v1 extensions and adding `PermanentDelegate`, `ConfidentialTransferMint` (`auto_approve_new_accounts = false` / `approve_policy = manual`, optional regulator `auditor_elgamal_pubkey`), and `ConfidentialTransferFeeConfig`.
  - **`transfer_with_fee`**: Unpacks mint & token accounts exclusively through `StateWithExtensions`, computes fees dynamically via `TransferFeeConfig::calculate_epoch_fee(Clock::get()?.epoch, amount)`, and executes `transfer_checked_with_fee`.
  - **`thaw_kyc_account`**: KYC/freeze authority thaws an individual account without modifying the mint-level `DefaultAccountState` (separate from `update_default_state`).
  - **`approve_confidential_account`**: `ct_authority` manually approves configured confidential accounts (`approve_policy = manual`).
  - **`seize_public_funds` / `freeze_compliance_account`**: `seizure_authority` exercises `PermanentDelegate` to seize public balances or freezes accounts.
  - **`harvest_withheld_tokens` / `withdraw_withheld_tokens` / `close_mint`**: Fee collection and zero-supply mint decommissioning.

- **Rust Client & LiteSVM Integration Tests** ([tests/tests/stablecoin_lifecycle.rs](tests/tests/stablecoin_lifecycle.rs))
  - Exercises Tasks 1–6 end-to-end against `spl_token_2022` and the on-chain ZK ElGamal Proof program.
  - Reads all mint and token account state exclusively through `StateWithExtensionsOwned`.
  - Covers the full Confidential Transfer lifecycle: third-party ATA creation -> KYC thaw -> owner-only `ConfigureAccount` -> manual `ApproveAccount` -> `DepositConfidentialTokens` -> `ApplyPendingBalance` (verifying `WithdrawConfidentialTokens` fails prior to applying pending balance) -> confidential `TransferWithFee` (5 proof context state accounts + rent cleanup) -> recipient `ApplyPendingBalance` -> `WithdrawConfidentialTokens`.

## Task Coverage

| Task | Requirement                                                                                                                                                             | Implementation                                                                                                                                                                                                                                                                                                                                                             | Verified by                                                                 |
| ---- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------- |
| 1    | Size and stack `TransferFeeConfig`, self-pointing `MetadataPointer`, frozen `DefaultAccountState`, and `MintCloseAuthority`, initializing each before `InitializeMint2` | [`create_mint.rs`](programs/remittance_stablecoin/src/instructions/create_mint.rs) — `initialize_mint_with_extensions` uses `ExtensionType::try_calculate_account_len` and orders every extension-init CPI before `initialize_mint2`                                                                                                                                       | `test_mint_v1_remittance_lifecycle`                                         |
| 2    | Protocol-level fee on every transfer, computed from the current epoch rather than a cached rate                                                                         | [`mint_and_transfer.rs`](programs/remittance_stablecoin/src/instructions/mint_and_transfer.rs) — `handle_transfer_with_fee` calls `transfer_checked_with_fee` with `TransferFeeConfig::calculate_epoch_fee(Clock::get()?.epoch, amount)`                                                                                                                                   | `test_mint_v1_remittance_lifecycle`                                         |
| 3    | Read mint and token-account state only through `StateWithExtensions`, never raw `unpack`                                                                                | [`instructions/mod.rs`](programs/remittance_stablecoin/src/instructions/mod.rs) — `unpack_mint_slice` / `unpack_account_slice`; client side in [`tests/src/lib.rs`](tests/src/lib.rs) uses `StateWithExtensionsOwned`                                                                                                                                                      | both lifecycle tests                                                        |
| 4    | KYC thaw of one frozen account, separate from any mint-level default-state change                                                                                       | [`kyc.rs`](programs/remittance_stablecoin/src/instructions/kyc.rs) — `handle_thaw_kyc_account` vs. `handle_update_default_state`                                                                                                                                                                                                                                           | `test_mint_v1_remittance_lifecycle`                                         |
| 5    | Re-issue with `PermanentDelegate` plus confidentiality under `approve_policy = manual`, and document the seizure/privacy gap                                            | [`create_mint.rs`](programs/remittance_stablecoin/src/instructions/create_mint.rs) — `handle_create_mint_v2` adds `PermanentDelegate`, `ConfidentialTransferMint` (`auto_approve_new_accounts = false`), and `ConfidentialTransferFeeConfig`; [`confidential.rs`](programs/remittance_stablecoin/src/instructions/confidential.rs) — `handle_approve_confidential_account` | `test_mint_v2_confidential_lifecycle_and_seizure_gap` and the section below |
| 6    | Full confidential lifecycle, applying pending balance before withdrawal                                                                                                 | [`ct_proofs.rs`](tests/src/ct_proofs.rs) and [`stablecoin_lifecycle.rs`](tests/tests/stablecoin_lifecycle.rs) — owner-only `ConfigureAccount`, manual `ApproveAccount`, `DepositConfidentialTokens`, `ApplyPendingBalance`, confidential `TransferWithFee`, recipient `ApplyPendingBalance`, `WithdrawConfidentialTokens`                                                  | `test_mint_v2_confidential_lifecycle_and_seizure_gap`                       |

Token-2022 confidential-transfer extensions cannot be added to an existing mint, so Task 5 is a fresh v2 mint that carries forward the v1 extension set rather than an in-place upgrade.

## Gap Analysis: Seizure Authority (`PermanentDelegate`) vs. Confidential Transfers

When both regulatory seizure (`PermanentDelegate`) and transaction privacy (`ConfidentialTransferMint`) are placed on the same Token-2022 mint, **a fundamental protocol-level gap remains**:

1. **Public Balances Are Seizable; Confidential Balances Are Not**:
   - `PermanentDelegate` empowers the compliance authority to transfer or burn tokens from any account's **public** `base.amount` balance without the owner's signature.
   - However, **confidential `pending` and `available` balances are ElGamal-encrypted under the account owner's public key**. Token-2022's `PermanentDelegate` does **not** override ZK proof verification: executing a confidential transfer or withdrawal requires a valid `CiphertextCommitmentEqualityProof` + `BatchedRangeProof` generated using the **owner's ElGamal secret key**. Neither the `PermanentDelegate` nor an `Auditor` can unilaterally seize or decrypt/spend encrypted confidential balances.
2. **What the Issuer _Can_ Still Do**:
   - **Freeze the account** (`FreezeAuthority`): Prevents the sanctioned wallet from depositing, applying pending balances, transferring, or withdrawing confidential tokens (locking the encrypted funds in place).
   - **Decrypt transfer amounts (if an Auditor key is set)**: The regulator's `auditor_elgamal_pubkey` can decrypt confidential transfer amounts in flight, providing auditability—but still **cannot** decrypt resting account balances or move funds.
   - **Seize public balances**: Any non-confidential balance (including tokens not yet deposited or already withdrawn) remains immediately seizable via `PermanentDelegate`.
3. **Mitigations in Real Regulated Systems**:
   - Closing this gap requires either a protocol-level clawback key / threshold decryption escrow at onboarding, off-chain legal compulsion to surrender keys/sign withdrawal, or restricting confidential transfers to KYC-attested participants with `approve_policy = manual` + `DefaultAccountState::Frozen`.

## Build & Test

```bash
# 1. Build the Anchor program (.so and generated TypeScript types)
anchor build

# 2. Run the Rust/LiteSVM integration test suite
cargo test --manifest-path tests/Cargo.toml --offline -- --nocapture
```

`anchor test` runs the same test command via the `scripts.test` entry in `Anchor.toml`.

Reference output from the LiteSVM integration suite:

![LiteSVM integration test output](docs/test_ss.png)
