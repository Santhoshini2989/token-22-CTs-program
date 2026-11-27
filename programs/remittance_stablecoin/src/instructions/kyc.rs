use anchor_lang::prelude::*;
use anchor_spl::{
    token_2022::{freeze_account, thaw_account, FreezeAccount, ThawAccount, Token2022},
    token_2022_extensions::{default_account_state_update, DefaultAccountStateUpdate},
};
use spl_token_2022_interface::state::AccountState;

use crate::{
    error::StablecoinError,
    instructions::{unpack_account_slice, unpack_mint_slice},
    state::{StablecoinConfig, STABLECOIN_CONFIG_SEED},
};

#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum MintAccountState {
    Initialized,
    Frozen,
}

impl From<MintAccountState> for AccountState {
    fn from(value: MintAccountState) -> Self {
        match value {
            MintAccountState::Initialized => AccountState::Initialized,
            MintAccountState::Frozen => AccountState::Frozen,
        }
    }
}

#[derive(Accounts)]
pub struct ThawKycAccount<'info> {
    pub kyc_authority: Signer<'info>,

    #[account(
        seeds = [STABLECOIN_CONFIG_SEED, mint.key().as_ref()],
        bump = config.bump,
        has_one = mint,
        has_one = kyc_authority @ StablecoinError::UnauthorizedRole,
    )]
    pub config: Account<'info, StablecoinConfig>,

    /// CHECK: Verified via StateWithExtensions.
    pub mint: UncheckedAccount<'info>,

    /// CHECK: Verified via StateWithExtensions.
    #[account(mut)]
    pub token_account: UncheckedAccount<'info>,

    pub token_program: Program<'info, Token2022>,
}

#[derive(Accounts)]
pub struct FreezeComplianceAccount<'info> {
    pub authority: Signer<'info>,

    #[account(
        seeds = [STABLECOIN_CONFIG_SEED, mint.key().as_ref()],
        bump = config.bump,
        has_one = mint,
        constraint = authority.key() == config.kyc_authority
            || authority.key() == config.seizure_authority
            @ StablecoinError::UnauthorizedRole,
    )]
    pub config: Account<'info, StablecoinConfig>,

    /// CHECK: Verified via StateWithExtensions.
    pub mint: UncheckedAccount<'info>,

    /// CHECK: Verified via StateWithExtensions.
    #[account(mut)]
    pub token_account: UncheckedAccount<'info>,

    pub token_program: Program<'info, Token2022>,
}

#[derive(Accounts)]
pub struct UpdateDefaultState<'info> {
    pub kyc_authority: Signer<'info>,

    #[account(
        seeds = [STABLECOIN_CONFIG_SEED, mint.key().as_ref()],
        bump = config.bump,
        has_one = mint,
        has_one = kyc_authority @ StablecoinError::UnauthorizedRole,
    )]
    pub config: Account<'info, StablecoinConfig>,

    /// CHECK: Verified via StateWithExtensions.
    #[account(mut)]
    pub mint: UncheckedAccount<'info>,

    pub token_program: Program<'info, Token2022>,
}

pub fn handle_thaw_kyc_account(ctx: Context<ThawKycAccount>) -> Result<()> {
    let mint_key = ctx.accounts.mint.key();
    {
        let mint_data = ctx.accounts.mint.try_borrow_data()?;
        let _mint_state = unpack_mint_slice(ctx.accounts.mint.owner, &mint_data)?;

        let acc_data = ctx.accounts.token_account.try_borrow_data()?;
        let acc_state =
            unpack_account_slice(ctx.accounts.token_account.owner, &acc_data, &mint_key)?;
        require!(
            acc_state.base.state == AccountState::Frozen,
            StablecoinError::AccountNotFrozen
        );
    }

    let signer_seeds: &[&[&[u8]]] = &[&[
        STABLECOIN_CONFIG_SEED,
        mint_key.as_ref(),
        &[ctx.accounts.config.bump],
    ]];

    thaw_account(CpiContext::new_with_signer(
        ctx.accounts.token_program.key(),
        ThawAccount {
            account: ctx.accounts.token_account.to_account_info(),
            mint: ctx.accounts.mint.to_account_info(),
            authority: ctx.accounts.config.to_account_info(),
        },
        signer_seeds,
    ))
}

pub fn handle_freeze_compliance_account(ctx: Context<FreezeComplianceAccount>) -> Result<()> {
    let mint_key = ctx.accounts.mint.key();
    {
        let mint_data = ctx.accounts.mint.try_borrow_data()?;
        let _mint_state = unpack_mint_slice(ctx.accounts.mint.owner, &mint_data)?;

        let acc_data = ctx.accounts.token_account.try_borrow_data()?;
        let acc_state =
            unpack_account_slice(ctx.accounts.token_account.owner, &acc_data, &mint_key)?;
        require!(
            acc_state.base.state != AccountState::Frozen,
            StablecoinError::AccountFrozen
        );
    }

    let signer_seeds: &[&[&[u8]]] = &[&[
        STABLECOIN_CONFIG_SEED,
        mint_key.as_ref(),
        &[ctx.accounts.config.bump],
    ]];

    freeze_account(CpiContext::new_with_signer(
        ctx.accounts.token_program.key(),
        FreezeAccount {
            account: ctx.accounts.token_account.to_account_info(),
            mint: ctx.accounts.mint.to_account_info(),
            authority: ctx.accounts.config.to_account_info(),
        },
        signer_seeds,
    ))
}

pub fn handle_update_default_state(
    ctx: Context<UpdateDefaultState>,
    new_state: MintAccountState,
) -> Result<()> {
    let mint_key = ctx.accounts.mint.key();
    {
        let mint_data = ctx.accounts.mint.try_borrow_data()?;
        let _mint_state = unpack_mint_slice(ctx.accounts.mint.owner, &mint_data)?;
    }

    let signer_seeds: &[&[&[u8]]] = &[&[
        STABLECOIN_CONFIG_SEED,
        mint_key.as_ref(),
        &[ctx.accounts.config.bump],
    ]];

    let spl_state: AccountState = new_state.into();
    default_account_state_update(
        CpiContext::new_with_signer(
            ctx.accounts.token_program.key(),
            DefaultAccountStateUpdate {
                token_program_id: ctx.accounts.token_program.to_account_info(),
                mint: ctx.accounts.mint.to_account_info(),
                freeze_authority: ctx.accounts.config.to_account_info(),
            },
            signer_seeds,
        ),
        &spl_state,
    )
}
