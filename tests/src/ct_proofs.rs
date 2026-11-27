//! Confidential transfer proof generation helpers built on `solana-zk-sdk` 7.0.x
//! and `solana-zk-elgamal-proof-interface` 0.1.x (matching `litesvm` 0.18.2's
//! `solana-zk-elgamal-proof-program` 4.3.2 and `spl_token_2022-11.0.0.so`).

use curve25519_dalek::scalar::Scalar;
use solana_zk_elgamal_proof_interface::proof_data::{
    BatchedGroupedCiphertext2HandlesValidityProofData,
    BatchedGroupedCiphertext3HandlesValidityProofData, BatchedRangeProofU256Data,
    BatchedRangeProofU64Data, CiphertextCommitmentEqualityProofData, PercentageWithCapProofData,
};
use solana_zk_sdk::{
    encryption::{
        auth_encryption::{AeCiphertext, AeKey},
        elgamal::{ElGamalCiphertext, ElGamalKeypair, ElGamalPubkey},
        grouped_elgamal::{GroupedElGamal, GroupedElGamalCiphertext},
        pedersen::{Pedersen, PedersenCommitment, PedersenOpening},
    },
    zk_elgamal_proof_program::{
        build_batched_grouped_ciphertext_2_handles_validity_proof_data,
        build_batched_grouped_ciphertext_3_handles_validity_proof_data,
        build_batched_range_proof_u256_data, build_batched_range_proof_u64_data,
        build_ciphertext_commitment_equality_proof_data, build_percentage_with_cap_proof_data,
    },
};
use solana_zk_sdk_pod::encryption::elgamal::PodElGamalCiphertext;

pub const TRANSFER_AMOUNT_LO_BITS: usize = 16;
pub const TRANSFER_AMOUNT_HI_BITS: usize = 32;
pub const FEE_AMOUNT_LO_BITS: usize = 16;
pub const FEE_AMOUNT_HI_BITS: usize = 32;
pub const REMAINING_BALANCE_BIT_LENGTH: usize = 64;
pub const DELTA_BIT_LENGTH: usize = 16;
pub const NET_TRANSFER_AMOUNT_BIT_LENGTH: usize = 64;
const MAX_FEE_BASIS_POINTS_SUB_ONE: u64 = 9_999;
const MAX_FEE_BASIS_POINTS: u64 = 10_000;
const ONE_IN_BASIS_POINTS: u128 = MAX_FEE_BASIS_POINTS as u128;

pub struct WithdrawProofData {
    pub equality_proof_data: CiphertextCommitmentEqualityProofData,
    pub range_proof_data: BatchedRangeProofU64Data,
}

pub struct TransferWithFeeProofData {
    pub equality_proof_data: CiphertextCommitmentEqualityProofData,
    pub transfer_amount_validity_proof_data: BatchedGroupedCiphertext3HandlesValidityProofData,
    pub auditor_ciphertext_lo: PodElGamalCiphertext,
    pub auditor_ciphertext_hi: PodElGamalCiphertext,
    pub percentage_with_cap_proof_data: PercentageWithCapProofData,
    pub fee_validity_proof_data: BatchedGroupedCiphertext2HandlesValidityProofData,
    pub range_proof_data: BatchedRangeProofU256Data,
}

fn try_split_u64(amount: u64, bit_length: usize) -> Option<(u64, u64)> {
    match bit_length {
        0 => Some((0, amount)),
        1..=63 => {
            let comp = u64::BITS.checked_sub(bit_length as u32)?;
            let lo = amount.checked_shl(comp)?.checked_shr(comp)?;
            let hi = amount.checked_shr(bit_length as u32)?;
            Some((lo, hi))
        }
        64 => Some((amount, 0)),
        _ => None,
    }
}

fn combine_ciphertexts(
    lo: &ElGamalCiphertext,
    hi: &ElGamalCiphertext,
    bit_length: usize,
) -> ElGamalCiphertext {
    let shift = Scalar::from(1_u64 << bit_length);
    lo + hi * shift
}

fn combine_commitments(
    lo: &PedersenCommitment,
    hi: &PedersenCommitment,
    bit_length: usize,
) -> PedersenCommitment {
    let shift = Scalar::from(1_u64 << bit_length);
    lo + hi * shift
}

fn combine_openings(
    lo: &PedersenOpening,
    hi: &PedersenOpening,
    bit_length: usize,
) -> PedersenOpening {
    let shift = Scalar::from(1_u64 << bit_length);
    lo + hi * shift
}

fn calculate_fee(transfer_amount: u64, fee_rate_basis_points: u16) -> Option<(u64, u64)> {
    let numerator = (transfer_amount as u128).checked_mul(fee_rate_basis_points as u128)?;
    let fee = numerator
        .checked_add(ONE_IN_BASIS_POINTS)?
        .checked_sub(1)?
        .checked_div(ONE_IN_BASIS_POINTS)?;
    let delta_fee = fee
        .checked_mul(ONE_IN_BASIS_POINTS)?
        .checked_sub(numerator)?;
    Some((fee as u64, delta_fee as u64))
}

pub fn generate_withdraw_proof_data(
    current_available_balance: &ElGamalCiphertext,
    current_balance: u64,
    withdraw_amount: u64,
    elgamal_keypair: &ElGamalKeypair,
) -> Result<WithdrawProofData, String> {
    let remaining_balance = current_balance
        .checked_sub(withdraw_amount)
        .ok_or_else(|| "insufficient confidential balance".to_string())?;
    let (remaining_commitment, remaining_opening) = Pedersen::new(remaining_balance);
    let encoded_withdraw = elgamal_keypair
        .pubkey()
        .encrypt_with(withdraw_amount, &PedersenOpening::default());
    let remaining_ciphertext = current_available_balance - encoded_withdraw;

    let equality_proof_data = build_ciphertext_commitment_equality_proof_data(
        elgamal_keypair,
        &remaining_ciphertext,
        &remaining_commitment,
        &remaining_opening,
        remaining_balance,
    )
    .map_err(|e| format!("equality proof: {e:?}"))?;

    let range_proof_data = build_batched_range_proof_u64_data(
        vec![&remaining_commitment],
        vec![remaining_balance],
        vec![REMAINING_BALANCE_BIT_LENGTH],
        vec![&remaining_opening],
    )
    .map_err(|e| format!("range u64 proof: {e:?}"))?;

    Ok(WithdrawProofData {
        equality_proof_data,
        range_proof_data,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn generate_transfer_with_fee_proof_data(
    current_available_balance: &ElGamalCiphertext,
    current_decryptable_available_balance: &AeCiphertext,
    transfer_amount: u64,
    source_elgamal_keypair: &ElGamalKeypair,
    aes_key: &AeKey,
    destination_elgamal_pubkey: &ElGamalPubkey,
    auditor_elgamal_pubkey: Option<&ElGamalPubkey>,
    withdraw_withheld_authority_elgamal_pubkey: &ElGamalPubkey,
    fee_rate_basis_points: u16,
    maximum_fee: u64,
) -> Result<TransferWithFeeProofData, String> {
    let default_auditor = ElGamalPubkey::default();
    let auditor_pk = auditor_elgamal_pubkey.unwrap_or(&default_auditor);

    let (transfer_lo, transfer_hi) = try_split_u64(transfer_amount, TRANSFER_AMOUNT_LO_BITS)
        .ok_or_else(|| "illegal transfer amount bit length".to_string())?;

    let transfer_opening_lo = PedersenOpening::new_rand();
    let transfer_opening_hi = PedersenOpening::new_rand();
    let grouped_lo: GroupedElGamalCiphertext<3> = GroupedElGamal::encrypt_with(
        [
            source_elgamal_keypair.pubkey(),
            destination_elgamal_pubkey,
            auditor_pk,
        ],
        transfer_lo,
        &transfer_opening_lo,
    );
    let grouped_hi: GroupedElGamalCiphertext<3> = GroupedElGamal::encrypt_with(
        [
            source_elgamal_keypair.pubkey(),
            destination_elgamal_pubkey,
            auditor_pk,
        ],
        transfer_hi,
        &transfer_opening_hi,
    );

    let current_decrypted = current_decryptable_available_balance
        .decrypt(aes_key)
        .ok_or_else(|| "failed to decrypt source AeCiphertext".to_string())?;
    let new_decrypted = current_decrypted
        .checked_sub(transfer_amount)
        .ok_or_else(|| "not enough confidential funds".to_string())?;
    let (new_avail_commitment, new_source_opening) = Pedersen::new(new_decrypted);

    let src_ct_lo = grouped_lo.to_elgamal_ciphertext(0).unwrap();
    let src_ct_hi = grouped_hi.to_elgamal_ciphertext(0).unwrap();
    let new_avail_ciphertext =
        current_available_balance - combine_ciphertexts(&src_ct_lo, &src_ct_hi, TRANSFER_AMOUNT_LO_BITS);

    let equality_proof_data = build_ciphertext_commitment_equality_proof_data(
        source_elgamal_keypair,
        &new_avail_ciphertext,
        &new_avail_commitment,
        &new_source_opening,
        new_decrypted,
    )
    .map_err(|e| format!("equality proof: {e:?}"))?;

    let transfer_amount_validity_proof_data =
        build_batched_grouped_ciphertext_3_handles_validity_proof_data(
            source_elgamal_keypair.pubkey(),
            destination_elgamal_pubkey,
            auditor_pk,
            &grouped_lo,
            &grouped_hi,
            transfer_lo,
            transfer_hi,
            &transfer_opening_lo,
            &transfer_opening_hi,
        )
        .map_err(|e| format!("3-handles validity proof: {e:?}"))?;

    let auditor_ciphertext_lo = transfer_amount_validity_proof_data
        .context
        .grouped_ciphertext_lo
        .try_extract_ciphertext(2)
        .map_err(|e| format!("extract auditor lo: {e:?}"))?;
    let auditor_ciphertext_hi = transfer_amount_validity_proof_data
        .context
        .grouped_ciphertext_hi
        .try_extract_ciphertext(2)
        .map_err(|e| format!("extract auditor hi: {e:?}"))?;

    let (raw_fee, raw_delta) =
        calculate_fee(transfer_amount, fee_rate_basis_points).ok_or("fee calc overflow")?;
    let (fee_amount, claimed_delta_fee) = if maximum_fee < raw_fee {
        (maximum_fee, 0)
    } else {
        (raw_fee, raw_delta)
    };
    let net_transfer_amount = transfer_amount
        .checked_sub(fee_amount)
        .ok_or("net transfer underflow")?;

    let (fee_lo, fee_hi) =
        try_split_u64(fee_amount, FEE_AMOUNT_LO_BITS).ok_or("illegal fee bit length")?;
    let fee_opening_lo = PedersenOpening::new_rand();
    let fee_opening_hi = PedersenOpening::new_rand();
    let fee_grouped_lo: GroupedElGamalCiphertext<2> = GroupedElGamal::encrypt_with(
        [
            destination_elgamal_pubkey,
            withdraw_withheld_authority_elgamal_pubkey,
        ],
        fee_lo,
        &fee_opening_lo,
    );
    let fee_grouped_hi: GroupedElGamalCiphertext<2> = GroupedElGamal::encrypt_with(
        [
            destination_elgamal_pubkey,
            withdraw_withheld_authority_elgamal_pubkey,
        ],
        fee_hi,
        &fee_opening_hi,
    );

    let combined_tx_comm = combine_commitments(
        &grouped_lo.commitment,
        &grouped_hi.commitment,
        TRANSFER_AMOUNT_LO_BITS,
    );
    let combined_tx_open = combine_openings(
        &transfer_opening_lo,
        &transfer_opening_hi,
        TRANSFER_AMOUNT_LO_BITS,
    );

    let combined_fee_comm = combine_commitments(
        &fee_grouped_lo.commitment,
        &fee_grouped_hi.commitment,
        FEE_AMOUNT_LO_BITS,
    );
    let combined_fee_open = combine_openings(&fee_opening_lo, &fee_opening_hi, FEE_AMOUNT_LO_BITS);

    let net_tx_comm = combined_tx_comm - combined_fee_comm;
    let net_tx_open = &combined_tx_open - &combined_fee_open;

    let (claimed_comm, claimed_open) = Pedersen::new(claimed_delta_fee);
    let fee_rate_scalar = Scalar::from(fee_rate_basis_points);
    let delta_comm =
        combined_fee_comm * Scalar::from(MAX_FEE_BASIS_POINTS) - combined_tx_comm * fee_rate_scalar;
    let delta_open = combined_fee_open.clone() * Scalar::from(MAX_FEE_BASIS_POINTS)
        - combined_tx_open * fee_rate_scalar;

    let percentage_with_cap_proof_data = build_percentage_with_cap_proof_data(
        &combined_fee_comm,
        &combined_fee_open,
        fee_amount,
        &delta_comm,
        &delta_open,
        claimed_delta_fee,
        &claimed_comm,
        &claimed_open,
        maximum_fee,
    )
    .map_err(|e| format!("percentage with cap proof: {e:?}"))?;

    let fee_validity_proof_data =
        build_batched_grouped_ciphertext_2_handles_validity_proof_data(
            destination_elgamal_pubkey,
            withdraw_withheld_authority_elgamal_pubkey,
            &fee_grouped_lo,
            &fee_grouped_hi,
            fee_lo,
            fee_hi,
            &fee_opening_lo,
            &fee_opening_hi,
        )
        .map_err(|e| format!("2-handles fee validity proof: {e:?}"))?;

    let delta_complement = MAX_FEE_BASIS_POINTS_SUB_ONE
        .checked_sub(claimed_delta_fee)
        .ok_or("delta complement underflow")?;
    let max_bps_sub_one_comm =
        Pedersen::with(MAX_FEE_BASIS_POINTS_SUB_ONE, &PedersenOpening::default());
    let claimed_complement_comm = max_bps_sub_one_comm - claimed_comm;
    let claimed_complement_open = PedersenOpening::default() - &claimed_open;

    let range_proof_data = build_batched_range_proof_u256_data(
        vec![
            &new_avail_commitment,
            &grouped_lo.commitment,
            &grouped_hi.commitment,
            &claimed_comm,
            &claimed_complement_comm,
            &fee_grouped_lo.commitment,
            &fee_grouped_hi.commitment,
            &net_tx_comm,
        ],
        vec![
            new_decrypted,
            transfer_lo,
            transfer_hi,
            claimed_delta_fee,
            delta_complement,
            fee_lo,
            fee_hi,
            net_transfer_amount,
        ],
        vec![
            REMAINING_BALANCE_BIT_LENGTH,
            TRANSFER_AMOUNT_LO_BITS,
            TRANSFER_AMOUNT_HI_BITS,
            DELTA_BIT_LENGTH,
            DELTA_BIT_LENGTH,
            FEE_AMOUNT_LO_BITS,
            FEE_AMOUNT_HI_BITS,
            NET_TRANSFER_AMOUNT_BIT_LENGTH,
        ],
        vec![
            &new_source_opening,
            &transfer_opening_lo,
            &transfer_opening_hi,
            &claimed_open,
            &claimed_complement_open,
            &fee_opening_lo,
            &fee_opening_hi,
            &net_tx_open,
        ],
    )
    .map_err(|e| format!("range u256 proof: {e:?}"))?;

    Ok(TransferWithFeeProofData {
        equality_proof_data,
        transfer_amount_validity_proof_data,
        auditor_ciphertext_lo,
        auditor_ciphertext_hi,
        percentage_with_cap_proof_data,
        fee_validity_proof_data,
        range_proof_data,
    })
}
