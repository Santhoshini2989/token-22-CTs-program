pub mod confidential;
pub mod create_mint;
pub mod fees_and_close;
pub mod kyc;
pub mod mint_and_transfer;

pub use confidential::*;
pub use create_mint::*;
pub use fees_and_close::*;
pub use kyc::*;
pub use mint_and_transfer::*;

use anchor_lang::prelude::*;
use spl_token_2022_interface::{
    extension::StateWithExtensions,
    state::{Account as SplAccount, Mint as SplMint},
};

use crate::error::StablecoinError;

pub fn unpack_mint_slice<'a>(
    mint_owner: &Pubkey,
    data: &'a [u8],
) -> Result<StateWithExtensions<'a, SplMint>> {
    require_keys_eq!(
        *mint_owner,
        anchor_spl::token_2022::ID,
        StablecoinError::InvalidMintOwner
    );
    StateWithExtensions::<SplMint>::unpack(data).map_err(|_| error!(StablecoinError::InvalidState))
}

pub fn unpack_account_slice<'a>(
    account_owner: &Pubkey,
    data: &'a [u8],
    expected_mint: &Pubkey,
) -> Result<StateWithExtensions<'a, SplAccount>> {
    require_keys_eq!(
        *account_owner,
        anchor_spl::token_2022::ID,
        StablecoinError::InvalidTokenAccountOwner
    );
    let state = StateWithExtensions::<SplAccount>::unpack(data)
        .map_err(|_| error!(StablecoinError::InvalidState))?;
    require_keys_eq!(
        state.base.mint,
        *expected_mint,
        StablecoinError::MintMismatch
    );
    Ok(state)
}
