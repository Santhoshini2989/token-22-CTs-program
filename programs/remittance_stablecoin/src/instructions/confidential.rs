use anchor_lang::{prelude::*, solana_program::program::invoke_signed};
use anchor_spl::token_2022::Token2022;
use spl_token_2022_interface::extension::{
    confidential_transfer::{
        instruction as ct_ix, ConfidentialTransferAccount, ConfidentialTransferMint,
    },
    default_account_state::DefaultAccountState,
    metadata_pointer::MetadataPointer,
    mint_close_authority::MintCloseAuthority,
    permanent_delegate::PermanentDelegate,
    transfer_fee::TransferFeeConfig,
    BaseStateWithExtensions,
};

use crate::{
    error::StablecoinError,
    instructions::{unpack_account_slice, unpack_mint_slice},
    state::{StablecoinConfig, STABLECOIN_CONFIG_SEED},
};

#[event]
pub struct MintStateInspected {
    pub mint: Pubkey,
    pub supply: u64,
    pub decimals: u8,
    pub transfer_fee_bps: u16,
    pub transfer_fee_max: u64,
    pub default_account_state: u8,
    pub has_metadata_pointer: bool,
    pub has_close_authority: bool,
    pub has_permanent_delegate: bool,
    pub has_confidential_transfer: bool,
    pub ct_auto_approve: bool,
}

#[derive(Accounts)]
pub struct ApproveConfidentialAccount<'info> {
    pub ct_authority: Signer<'info>,

    #[account(
        seeds = [STABLECOIN_CONFIG_SEED, mint.key().as_ref()],
        bump = config.bump,
        has_one = mint,
        has_one = ct_authority @ StablecoinError::UnauthorizedRole,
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
pub struct InspectMintState<'info> {
    /// CHECK: Verified via StateWithExtensions.
    pub mint: UncheckedAccount<'info>,
}

pub fn handle_approve_confidential_account(ctx: Context<ApproveConfidentialAccount>) -> Result<()> {
    require!(
        ctx.accounts.config.confidential_enabled,
        StablecoinError::ConfidentialNotEnabled
    );

    let mint_key = ctx.accounts.mint.key();
    let config_key = ctx.accounts.config.key();
    {
        let mint_data = ctx.accounts.mint.try_borrow_data()?;
        let mint_state = unpack_mint_slice(ctx.accounts.mint.owner, &mint_data)?;
        let ct_mint = mint_state
            .get_extension::<ConfidentialTransferMint>()
            .map_err(|_| error!(StablecoinError::MissingExtension))?;
        let ct_auth: Option<Pubkey> = ct_mint.authority.into();
        require!(
            ct_auth == Some(config_key),
            StablecoinError::UnauthorizedRole
        );

        let acc_data = ctx.accounts.token_account.try_borrow_data()?;
        let acc_state =
            unpack_account_slice(ctx.accounts.token_account.owner, &acc_data, &mint_key)?;
        let _ct_acc = acc_state
            .get_extension::<ConfidentialTransferAccount>()
            .map_err(|_| error!(StablecoinError::MissingExtension))?;
    }

    let ix = ct_ix::approve_account(
        &ctx.accounts.token_program.key(),
        &ctx.accounts.token_account.key(),
        &mint_key,
        &config_key,
        &[],
    )?;

    let signer_seeds: &[&[&[u8]]] = &[&[
        STABLECOIN_CONFIG_SEED,
        mint_key.as_ref(),
        &[ctx.accounts.config.bump],
    ]];

    invoke_signed(
        &ix,
        &[
            ctx.accounts.token_account.to_account_info(),
            ctx.accounts.mint.to_account_info(),
            ctx.accounts.config.to_account_info(),
        ],
        signer_seeds,
    )
    .map_err(Into::into)
}

pub fn handle_inspect_mint_state(ctx: Context<InspectMintState>) -> Result<()> {
    let mint_data = ctx.accounts.mint.try_borrow_data()?;
    let mint_state = unpack_mint_slice(ctx.accounts.mint.owner, &mint_data)?;

    let fee_cfg = mint_state
        .get_extension::<TransferFeeConfig>()
        .map_err(|_| error!(StablecoinError::MissingExtension))?;
    let current_epoch = Clock::get()?.epoch;
    let active_fee = fee_cfg.get_epoch_fee(current_epoch);

    let default_state = mint_state
        .get_extension::<DefaultAccountState>()
        .map_err(|_| error!(StablecoinError::MissingExtension))?;

    let has_metadata_pointer = mint_state.get_extension::<MetadataPointer>().is_ok();
    let has_close_authority = mint_state.get_extension::<MintCloseAuthority>().is_ok();
    let has_permanent_delegate = mint_state.get_extension::<PermanentDelegate>().is_ok();

    let (has_confidential_transfer, ct_auto_approve) =
        match mint_state.get_extension::<ConfidentialTransferMint>() {
            Ok(ct) => (true, bool::from(ct.auto_approve_new_accounts)),
            Err(_) => (false, false),
        };

    emit!(MintStateInspected {
        mint: ctx.accounts.mint.key(),
        supply: mint_state.base.supply,
        decimals: mint_state.base.decimals,
        transfer_fee_bps: u16::from(active_fee.transfer_fee_basis_points),
        transfer_fee_max: u64::from(active_fee.maximum_fee),
        default_account_state: default_state.state,
        has_metadata_pointer,
        has_close_authority,
        has_permanent_delegate,
        has_confidential_transfer,
        ct_auto_approve,
    });

    Ok(())
}
