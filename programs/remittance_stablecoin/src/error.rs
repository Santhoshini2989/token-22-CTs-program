use anchor_lang::prelude::*;

#[error_code]
pub enum StablecoinError {
    #[msg("Account is not owned by the Token-2022 program")]
    InvalidTokenAccountOwner,

    #[msg("Mint is not owned by the Token-2022 program")]
    InvalidMintOwner,

    #[msg("Token account must be frozen before KYC thaw")]
    AccountNotFrozen,

    #[msg("Token account is frozen and cannot execute this action")]
    AccountFrozen,

    #[msg("Required Token-2022 extension is missing on account or mint")]
    MissingExtension,

    #[msg("Confidential transfers are not enabled on this mint")]
    ConfidentialNotEnabled,

    #[msg("Permanent delegate is not enabled on this mint")]
    PermanentDelegateNotEnabled,

    #[msg("Signer is not authorized for this governance role")]
    UnauthorizedRole,

    #[msg("Mint supply must be zero before closing")]
    MintNotEmpty,

    #[msg("Arithmetic overflow while calculating fee or account size")]
    ArithmeticOverflow,

    #[msg("Invalid mint or token account state")]
    InvalidState,

    #[msg("Token account does not belong to the expected mint")]
    MintMismatch,
}
