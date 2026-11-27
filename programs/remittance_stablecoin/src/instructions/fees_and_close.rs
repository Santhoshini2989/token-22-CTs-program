use anchor_lang::prelude::*;
use anchor_spl::{
    token_2022::{close_account, CloseAccount, Token2022},
    token_2022_extensions::{
        harvest_withheld_tokens_to_mint, withdraw_withheld_tokens_from_mint,
        HarvestWithheldTokensToMint, WithdrawWithheldTokensFromMint,
    },
};

use crate::{
    error::StablecoinError,
    instructions::{unpack_account_slice, unpack_mint_slice},
    state::{StablecoinConfig, STABLECOIN_CONFIG_SEED},
};

#[derive(Accounts)]
pub struct HarvestWithheldTokens<'info> {
    /// CHECK: Verified via StateWithExtensions.
    #[account(mut)]
    pub mint: UncheckedAccount<'info>,

    pub token_program: Program<'info, Token2022>,
}

#[derive(Accounts)]
pub struct WithdrawWithheldTokens<'info> {
    pub fee_authority: Signer<'info>,

    #[account(
        seeds = [STABLECOIN_CONFIG_SEED, mint.key().as_ref()],
        bump = config.bump,
        has_one = mint,
        has_one = fee_authority @ StablecoinError::UnauthorizedRole,
    )]
    pub config: Account<'info, StablecoinConfig>,

    /// CHECK: Verified via StateWithExtensions.
    #[account(mut)]
    pub mint: UncheckedAccount<'info>,

    /// CHECK: Verified via StateWithExtensions.
    #[account(mut)]
    pub fee_destination: UncheckedAccount<'info>,

    pub token_program: Program<'info, Token2022>,
}

#[derive(Accounts)]
pub struct CloseMint<'info> {
    #[account(mut)]
    pub issuer: Signer<'info>,

    #[account(
        mut,
        close = lamport_destination,
        seeds = [STABLECOIN_CONFIG_SEED, mint.key().as_ref()],
        bump = config.bump,
        has_one = mint,
        has_one = issuer @ StablecoinError::UnauthorizedRole,
    )]
    pub config: Account<'info, StablecoinConfig>,

    /// CHECK: Verified via StateWithExtensions.
    #[account(mut)]
    pub mint: UncheckedAccount<'info>,

    /// CHECK: Receives reclaimed rent lamports from both mint and config PDA.
    #[account(mut)]
    pub lamport_destination: UncheckedAccount<'info>,

    pub token_program: Program<'info, Token2022>,
}

pub fn handle_harvest_withheld_tokens<'info>(
    ctx: Context<'info, HarvestWithheldTokens<'info>>,
) -> Result<()> {
    let mint_key = ctx.accounts.mint.key();
    {
        let mint_data = ctx.accounts.mint.try_borrow_data()?;
        let _mint_state = unpack_mint_slice(ctx.accounts.mint.owner, &mint_data)?;
    }

    let sources: Vec<AccountInfo<'info>> = ctx.remaining_accounts.to_vec();
    for src in &sources {
        let data = src.try_borrow_data()?;
        let _acc = unpack_account_slice(src.owner, &data, &mint_key)?;
    }

    harvest_withheld_tokens_to_mint(
        CpiContext::new(
            ctx.accounts.token_program.key(),
            HarvestWithheldTokensToMint {
                token_program_id: ctx.accounts.token_program.to_account_info(),
                mint: ctx.accounts.mint.to_account_info(),
            },
        ),
        sources,
    )
}

pub fn handle_withdraw_withheld_tokens(ctx: Context<WithdrawWithheldTokens>) -> Result<()> {
    let mint_key = ctx.accounts.mint.key();
    {
        let mint_data = ctx.accounts.mint.try_borrow_data()?;
        let _mint_state = unpack_mint_slice(ctx.accounts.mint.owner, &mint_data)?;

        let dst_data = ctx.accounts.fee_destination.try_borrow_data()?;
        let _dst_state =
            unpack_account_slice(ctx.accounts.fee_destination.owner, &dst_data, &mint_key)?;
    }

    let signer_seeds: &[&[&[u8]]] = &[&[
        STABLECOIN_CONFIG_SEED,
        mint_key.as_ref(),
        &[ctx.accounts.config.bump],
    ]];

    withdraw_withheld_tokens_from_mint(CpiContext::new_with_signer(
        ctx.accounts.token_program.key(),
        WithdrawWithheldTokensFromMint {
            token_program_id: ctx.accounts.token_program.to_account_info(),
            mint: ctx.accounts.mint.to_account_info(),
            destination: ctx.accounts.fee_destination.to_account_info(),
            authority: ctx.accounts.config.to_account_info(),
        },
        signer_seeds,
    ))
}

pub fn handle_close_mint(ctx: Context<CloseMint>) -> Result<()> {
    let mint_key = ctx.accounts.mint.key();
    {
        let mint_data = ctx.accounts.mint.try_borrow_data()?;
        let mint_state = unpack_mint_slice(ctx.accounts.mint.owner, &mint_data)?;
        require!(mint_state.base.supply == 0, StablecoinError::MintNotEmpty);
    }

    let signer_seeds: &[&[&[u8]]] = &[&[
        STABLECOIN_CONFIG_SEED,
        mint_key.as_ref(),
        &[ctx.accounts.config.bump],
    ]];

    close_account(CpiContext::new_with_signer(
        ctx.accounts.token_program.key(),
        CloseAccount {
            account: ctx.accounts.mint.to_account_info(),
            destination: ctx.accounts.lamport_destination.to_account_info(),
            authority: ctx.accounts.config.to_account_info(),
        },
        signer_seeds,
    ))
}
