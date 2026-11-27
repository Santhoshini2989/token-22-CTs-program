use anchor_lang::prelude::*;

pub const STABLECOIN_CONFIG_SEED: &[u8] = b"stablecoin_config";

#[account]
#[derive(InitSpace)]
pub struct StablecoinConfig {
    pub mint: Pubkey,
    pub issuer: Pubkey,
    pub kyc_authority: Pubkey,
    pub seizure_authority: Pubkey,
    pub fee_authority: Pubkey,
    pub ct_authority: Pubkey,
    pub decimals: u8,
    pub version: u8,
    pub confidential_enabled: bool,
    pub permanent_delegate_enabled: bool,
    pub bump: u8,
}

impl StablecoinConfig {
    pub fn check_authority(&self, signer: &Pubkey, expected: &Pubkey) -> bool {
        signer == expected
    }
}
