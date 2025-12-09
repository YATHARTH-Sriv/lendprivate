use anchor_lang::prelude::*;
use arcium_anchor::prelude::*;
use anchor_spl::{
    associated_token::AssociatedToken,
    token_interface::{ Mint, TokenAccount, TokenInterface},
};
use pyth_solana_receiver_sdk::price_update::{PriceUpdateV2};
pub mod constants;
pub mod state;
pub mod handlers;
pub mod error;
pub use state::*;
use constants::*;
pub use error::ErrorCode;

declare_id!("A1H7beryeUHxHtKBkp3hMnXup5V1rpGPnPim4wH1xaXk");

#[arcium_program]
pub mod lending {
    use super::*;

    pub fn process_init_bank(ctx: Context<InitBank>, liquidation_threshold: u64, max_ltv: u64) ->     Result<()> {
        let bank = &mut ctx.accounts.bank;
        bank.mint_address = ctx.accounts.mint.key();
        bank.authority = ctx.accounts.signer.key();
        bank.liquidation_threshold = liquidation_threshold;
        bank.max_ltv = max_ltv;
        Ok(())
    }
    pub fn process_init_user(ctx: Context<InitUser>, usdc_address: Pubkey) -> Result<()> {
        let user = &mut ctx.accounts.user_account;
        user.owner = ctx.accounts.signer.key();
        user.usdc_address = usdc_address;
        
        let now = Clock::get()?.unix_timestamp; 
        user.last_updated = now;

        Ok(())
    }


    pub fn init_deposit_comp_def(ctx: Context<InitDepositCompDef>) -> Result<()> {
        handlers::deposit::init_deposit_comp_def(ctx)
    }
    pub fn init_withdraw_comp_def(ctx: Context<InitWithdrawCompDef>) -> Result<()> {
        handlers::withdraw::init_withdraw_comp_def(ctx)
    }
    pub fn init_borrow_comp_def(ctx: Context<InitBorrowCompDef>) -> Result<()> {
        handlers::borrow::init_borrow_comp_def(ctx)
    }
    pub fn init_repay_comp_def(ctx: Context<InitRepayCompDef>) -> Result<()> {
        handlers::repay::init_repay_comp_def(ctx)
    }
    pub fn init_liquidate_comp_def(ctx: Context<InitLiquidateCompDef>) -> Result<()> {
        handlers::liquidate::init_liquidate_comp_def(ctx)
    }
    pub fn init_accrue_interest_comp_def(ctx: Context<InitAccrueInterestCompDef>) -> Result<()> {
        handlers::interest::init_accrue_interest_comp_def(ctx)
    }




    pub fn deposit_usdc_encrypted(
        ctx: Context<DepositUsdcEncrypted>,
        computation_offset: u64,
        amount: u64,
        pub_key: [u8; 32],
        nonce: u128,
        total_deposits_ciphertext: [u8; 32],
        total_deposit_shares_ciphertext: [u8; 32],
        user_deposited_ciphertext: [u8; 32],
        user_deposit_shares_ciphertext: [u8; 32],
    ) -> Result<()> {
       handlers::deposit::deposit_usdc_encrypted(ctx, computation_offset, amount, pub_key, nonce, total_deposits_ciphertext, total_deposit_shares_ciphertext, user_deposited_ciphertext, user_deposit_shares_ciphertext)
    }
    #[arcium_callback(encrypted_ix = "deposit_encrypted")]
    pub fn deposit_encrypted_callback(
        ctx: Context<DepositEncryptedCallback>,
        output: ComputationOutputs<DepositEncryptedOutput>,
    ) -> Result<()> {
        handlers::deposit::deposit_encrypted_callback(ctx, output)
    }
 


    pub fn withdraw_usdc_encrypted(
        ctx: Context<WithdrawUsdcEncrypted>,
        computation_offset: u64,
        amount: u64,
        pub_key: [u8; 32],
        nonce: u128,
        total_deposits_ciphertext: [u8; 32],
        total_deposit_shares_ciphertext: [u8; 32],
        user_deposited_ciphertext: [u8; 32],
        user_deposit_shares_ciphertext: [u8; 32],
    ) -> Result<()> {
        handlers::withdraw::withdraw_usdc_encrypted(ctx, computation_offset, amount, pub_key, nonce, total_deposits_ciphertext, total_deposit_shares_ciphertext, user_deposited_ciphertext, user_deposit_shares_ciphertext)
    }
    #[arcium_callback(encrypted_ix = "withdraw_encrypted")]
    pub fn withdraw_encrypted_callback(
        ctx: Context<WithdrawEncryptedCallback>,
        output: ComputationOutputs<WithdrawEncryptedOutput>,
    ) -> Result<()> {
        handlers::withdraw::withdraw_encrypted_callback(ctx, output)
    }



    /// Borrow tokens against deposited collateral
    /// The LTV check happens inside the encrypted circuit
    pub fn borrow_usdc_encrypted(
        ctx: Context<BorrowUsdcEncrypted>,
        computation_offset: u64,
        amount: u64,
        pub_key: [u8; 32],
        nonce: u128,
        // Encrypted state inputs
        user_deposited_collateral_ciphertext: [u8; 32],
        user_borrowed_ciphertext: [u8; 32],
        user_borrowed_shares_ciphertext: [u8; 32],
        total_borrowed_ciphertext: [u8; 32],
        total_borrowed_shares_ciphertext: [u8; 32],
    ) -> Result<()> {
        handlers::borrow::borrow_usdc_encrypted(ctx, computation_offset, amount, pub_key, nonce, user_deposited_collateral_ciphertext, user_borrowed_ciphertext, user_borrowed_shares_ciphertext, total_borrowed_ciphertext, total_borrowed_shares_ciphertext)
    }
    #[arcium_callback(encrypted_ix = "borrow_encrypted")]
    pub fn borrow_encrypted_callback(
        ctx: Context<BorrowEncryptedCallback>,
        output: ComputationOutputs<BorrowEncryptedOutput>,
    ) -> Result<()> {
        handlers::borrow::borrow_encrypted_callback(ctx, output)
    }


    /// Repay borrowed tokens to reduce debt
    /// Recalculates health factor inside the encrypted circuit
    pub fn repay_usdc_encrypted(
        ctx: Context<RepayUsdcEncrypted>,
        computation_offset: u64,
        amount: u64,
        pub_key: [u8; 32],
        nonce: u128,
        // Encrypted state inputs
        user_deposited_collateral_ciphertext: [u8; 32],
        user_borrowed_ciphertext: [u8; 32],
        user_borrowed_shares_ciphertext: [u8; 32],
        total_borrowed_ciphertext: [u8; 32],
        total_borrowed_shares_ciphertext: [u8; 32],
    ) -> Result<()> {
        handlers::repay::repay_usdc_encrypted(ctx, computation_offset, amount, pub_key, nonce, user_deposited_collateral_ciphertext, user_borrowed_ciphertext, user_borrowed_shares_ciphertext, total_borrowed_ciphertext, total_borrowed_shares_ciphertext)
    }
    #[arcium_callback(encrypted_ix = "repay_encrypted")]
    pub fn repay_encrypted_callback(
        ctx: Context<RepayEncryptedCallback>,
        output: ComputationOutputs<RepayEncryptedOutput>,
    ) -> Result<()> {
        handlers::repay::repay_encrypted_callback(ctx, output)
    }


    /// Liquidate an undercollateralized position
    /// The health factor check happens inside the encrypted circuit
    pub fn liquidate_encrypted(
        ctx: Context<LiquidateEncrypted>,
        computation_offset: u64,
        pub_key: [u8; 32],
        nonce: u128,
        // Encrypted state inputs (from the user being liquidated)
        user_deposited_collateral_ciphertext: [u8; 32],
        user_collateral_shares_ciphertext: [u8; 32],
        user_borrowed_ciphertext: [u8; 32],
        user_borrowed_shares_ciphertext: [u8; 32],
        // Bank state
        total_deposits_ciphertext: [u8; 32],
        total_deposit_shares_ciphertext: [u8; 32],
        total_borrowed_ciphertext: [u8; 32],
        total_borrowed_shares_ciphertext: [u8; 32],
    ) -> Result<()> {
        handlers::liquidate::liquidate_encrypted(
            ctx, computation_offset, pub_key, nonce,
            user_deposited_collateral_ciphertext, user_collateral_shares_ciphertext,
            user_borrowed_ciphertext, user_borrowed_shares_ciphertext,
            total_deposits_ciphertext, total_deposit_shares_ciphertext,
            total_borrowed_ciphertext, total_borrowed_shares_ciphertext
        )
    }
    #[arcium_callback(encrypted_ix = "liquidate_encrypted")]
    pub fn liquidate_encrypted_callback(
        ctx: Context<LiquidateEncryptedCallback>,
        output: ComputationOutputs<LiquidateEncryptedOutput>,
    ) -> Result<()> {
        handlers::liquidate::liquidate_encrypted_callback(ctx, output)
    }


    /// Accrue interest on borrowed positions
    /// Interest calculation happens entirely inside the encrypted circuit
    /// This keeps the actual borrowed amounts private while still allowing interest to accrue
    pub fn accrue_interest_encrypted(
        ctx: Context<AccrueInterestEncrypted>,
        computation_offset: u64,
        pub_key: [u8; 32],
        nonce: u128,
        // Encrypted state inputs
        total_borrowed_ciphertext: [u8; 32],
        total_borrowed_shares_ciphertext: [u8; 32],
        user_borrowed_ciphertext: [u8; 32],
        user_borrowed_shares_ciphertext: [u8; 32],
        user_deposited_collateral_ciphertext: [u8; 32],
    ) -> Result<()> {
        handlers::interest::accrue_interest_encrypted(
            ctx, computation_offset, pub_key, nonce,
            total_borrowed_ciphertext, total_borrowed_shares_ciphertext,
            user_borrowed_ciphertext, user_borrowed_shares_ciphertext,
            user_deposited_collateral_ciphertext
        )
    }
    #[arcium_callback(encrypted_ix = "accrue_interest_encrypted")]
    pub fn accrue_interest_encrypted_callback(
        ctx: Context<AccrueInterestEncryptedCallback>,
        output: ComputationOutputs<AccrueInterestEncryptedOutput>,
    ) -> Result<()> {
        handlers::interest::accrue_interest_encrypted_callback(ctx, output)
    }


}





#[init_computation_definition_accounts("deposit_encrypted", payer)]
#[derive(Accounts)]
pub struct InitDepositCompDef<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(
        mut,
        address = derive_mxe_pda!()
    )]
    pub mxe_account: Box<Account<'info, MXEAccount>>,
    #[account(mut)]
    /// CHECK: comp_def_account, checked by arcium program.
    /// Can't check it here as it's not initialized yet.
    pub comp_def_account: UncheckedAccount<'info>,
    pub arcium_program: Program<'info, Arcium>,
    pub system_program: Program<'info, System>,
}

#[queue_computation_accounts("deposit_encrypted", signer)]
#[derive(Accounts)]
#[instruction(computation_offset: u64)]
pub struct DepositUsdcEncrypted<'info> {
    #[account(mut)]
    pub signer: Signer<'info>,
    pub mint: Box<InterfaceAccount<'info, Mint>>,
    #[account(
        init_if_needed,
        space = 9,
        payer = signer,
        seeds = [&SIGN_PDA_SEED],
        bump,
        address = derive_sign_pda!(),
    )]
    pub sign_pda_account: Account<'info, SignerAccount>,
    #[account(
        mut,
        seeds = [mint.key().as_ref()],
        bump,
    )]
    pub bank: Box<Account<'info, Bank>>,
    #[account(
        mut,
        seeds = [b"treasury", mint.key().as_ref()],
        bump,
    )]
    pub bank_token_account: Box<InterfaceAccount<'info, TokenAccount>>,
    #[account(
        mut,
        seeds = [signer.key().as_ref()],
        bump,
    )]
    pub user_account: Box<Account<'info, User>>,
    #[account(
        mut,
        associated_token::mint = mint,
        associated_token::authority = signer,
        associated_token::token_program = token_program,
    )]
    pub user_token_account: Box<InterfaceAccount<'info, TokenAccount>>,
    #[account(address = derive_mxe_pda!())]
    pub mxe_account: Account<'info, MXEAccount>,
    #[account(
        mut,
        address = derive_mempool_pda!()
    )]
    /// CHECK: mempool_account, checked by the arcium program.
    pub mempool_account: UncheckedAccount<'info>,
    #[account(
        mut,
        address = derive_execpool_pda!()
    )]
    /// CHECK: executing_pool, checked by the arcium program.
    pub executing_pool: UncheckedAccount<'info>,
    #[account(
        mut,
        address = derive_comp_pda!(computation_offset)
    )]
    /// CHECK: computation_account, checked by the arcium program.
    pub computation_account: UncheckedAccount<'info>,
    #[account(
        address = derive_comp_def_pda!(COMP_DEF_OFFSET_DEPOSIT_ENCRYPTED)
    )]
    pub comp_def_account: Account<'info, ComputationDefinitionAccount>,
    #[account(
        mut,
        address = derive_cluster_pda!(mxe_account, ErrorCode::ClusterNotSet)
    )]
    pub cluster_account: Account<'info, Cluster>,
    #[account(
        mut,
        address = ARCIUM_FEE_POOL_ACCOUNT_ADDRESS,
    )]
    pub pool_account: Account<'info, FeePool>,
    #[account(
        address = ARCIUM_CLOCK_ACCOUNT_ADDRESS
    )]
    pub clock_account: Account<'info, ClockAccount>,
    pub token_program: Interface<'info, TokenInterface>,
    pub associated_token_program: Program<'info, AssociatedToken>,
    pub system_program: Program<'info, System>,
    pub arcium_program: Program<'info, Arcium>,
}

#[callback_accounts("deposit_encrypted")]
#[derive(Accounts)]
pub struct DepositEncryptedCallback<'info> {
    pub arcium_program: Program<'info, Arcium>,
    #[account(
        address = derive_comp_def_pda!(COMP_DEF_OFFSET_DEPOSIT_ENCRYPTED)
    )]
    pub comp_def_account: Account<'info, ComputationDefinitionAccount>,
    #[account(address = ::anchor_lang::solana_program::sysvar::instructions::ID)]
    /// CHECK: instructions_sysvar, enforced by address check above
    pub instructions_sysvar: AccountInfo<'info>,
    #[account(mut)]
    pub bank: Account<'info, Bank>,
    #[account(mut)]
    pub user_account: Account<'info, User>,
}



#[init_computation_definition_accounts("withdraw_encrypted", payer)]
#[derive(Accounts)]
pub struct InitWithdrawCompDef<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(
        mut,
        address = derive_mxe_pda!()
    )]
    pub mxe_account: Box<Account<'info, MXEAccount>>,
    #[account(mut)]
    /// CHECK: comp_def_account, checked by arcium program.
    pub comp_def_account: UncheckedAccount<'info>,
    pub arcium_program: Program<'info, Arcium>,
    pub system_program: Program<'info, System>,
}

#[queue_computation_accounts("withdraw_encrypted", signer)]
#[derive(Accounts)]
#[instruction(computation_offset: u64)]
pub struct WithdrawUsdcEncrypted<'info> {
    #[account(mut)]
    pub signer: Signer<'info>,
    pub mint: Box<InterfaceAccount<'info, Mint>>,
    #[account(
        init_if_needed,
        space = 9,
        payer = signer,
        seeds = [&SIGN_PDA_SEED],
        bump,
        address = derive_sign_pda!(),
    )]
    pub sign_pda_account: Account<'info, SignerAccount>,
    #[account(
        mut,
        seeds = [mint.key().as_ref()],
        bump,
    )]
    pub bank: Box<Account<'info, Bank>>,
    #[account(
        mut,
        seeds = [b"treasury", mint.key().as_ref()],
        bump,
    )]
    pub bank_token_account: Box<InterfaceAccount<'info, TokenAccount>>,
    #[account(
        mut,
        seeds = [signer.key().as_ref()],
        bump,
    )]
    pub user_account: Box<Account<'info, User>>,
    #[account(
        init_if_needed,
        payer = signer,
        associated_token::mint = mint,
        associated_token::authority = signer,
        associated_token::token_program = token_program,
    )]
    pub user_token_account: Box<InterfaceAccount<'info, TokenAccount>>,
    #[account(address = derive_mxe_pda!())]
    pub mxe_account: Account<'info, MXEAccount>,
    #[account(
        mut,
        address = derive_mempool_pda!()
    )]
    /// CHECK: mempool_account, checked by the arcium program.
    pub mempool_account: UncheckedAccount<'info>,
    #[account(
        mut,
        address = derive_execpool_pda!()
    )]
    /// CHECK: executing_pool, checked by the arcium program.
    pub executing_pool: UncheckedAccount<'info>,
    #[account(
        mut,
        address = derive_comp_pda!(computation_offset)
    )]
    /// CHECK: computation_account, checked by the arcium program.
    pub computation_account: UncheckedAccount<'info>,
    #[account(
        address = derive_comp_def_pda!(COMP_DEF_OFFSET_WITHDRAW_ENCRYPTED)
    )]
    pub comp_def_account: Account<'info, ComputationDefinitionAccount>,
    #[account(
        mut,
        address = derive_cluster_pda!(mxe_account, ErrorCode::ClusterNotSet)
    )]
    pub cluster_account: Account<'info, Cluster>,
    #[account(
        mut,
        address = ARCIUM_FEE_POOL_ACCOUNT_ADDRESS,
    )]
    pub pool_account: Account<'info, FeePool>,
    #[account(
        address = ARCIUM_CLOCK_ACCOUNT_ADDRESS
    )]
    pub clock_account: Account<'info, ClockAccount>,
    pub token_program: Interface<'info, TokenInterface>,
    pub associated_token_program: Program<'info, AssociatedToken>,
    pub system_program: Program<'info, System>,
    pub arcium_program: Program<'info, Arcium>,
}

#[callback_accounts("withdraw_encrypted")]
#[derive(Accounts)]
pub struct WithdrawEncryptedCallback<'info> {
    pub arcium_program: Program<'info, Arcium>,
    #[account(
        address = derive_comp_def_pda!(COMP_DEF_OFFSET_WITHDRAW_ENCRYPTED)
    )]
    pub comp_def_account: Account<'info, ComputationDefinitionAccount>,
    #[account(address = ::anchor_lang::solana_program::sysvar::instructions::ID)]
    /// CHECK: instructions_sysvar, enforced by address check above
    pub instructions_sysvar: AccountInfo<'info>,
    #[account(mut)]
    pub bank: Account<'info, Bank>,
    #[account(mut)]
    pub user_account: Account<'info, User>,
}



#[init_computation_definition_accounts("borrow_encrypted", payer)]
#[derive(Accounts)]
pub struct InitBorrowCompDef<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(
        mut,
        address = derive_mxe_pda!()
    )]
    pub mxe_account: Box<Account<'info, MXEAccount>>,
    #[account(mut)]
    /// CHECK: comp_def_account, checked by arcium program.
    pub comp_def_account: UncheckedAccount<'info>,
    pub arcium_program: Program<'info, Arcium>,
    pub system_program: Program<'info, System>,
}

#[queue_computation_accounts("borrow_encrypted", signer)]
#[derive(Accounts)]
#[instruction(computation_offset: u64)]
pub struct BorrowUsdcEncrypted<'info> {
    #[account(mut)]
    pub signer: Signer<'info>,
    pub mint: Box<InterfaceAccount<'info, Mint>>,
    #[account(
        init_if_needed,
        space = 9,
        payer = signer,
        seeds = [&SIGN_PDA_SEED],
        bump,
        address = derive_sign_pda!(),
    )]
    pub sign_pda_account: Account<'info, SignerAccount>,
    #[account(
        mut,
        seeds = [mint.key().as_ref()],
        bump,
    )]
    pub bank: Box<Account<'info, Bank>>,
    #[account(
        mut,
        seeds = [b"treasury", mint.key().as_ref()],
        bump,
    )]
    pub bank_token_account: Box<InterfaceAccount<'info, TokenAccount>>,
    #[account(
        mut,
        seeds = [signer.key().as_ref()],
        bump,
    )]
    pub user_account: Box<Account<'info, User>>,
    #[account(
        init_if_needed,
        payer = signer,
        associated_token::mint = mint,
        associated_token::authority = signer,
        associated_token::token_program = token_program,
    )]
    pub user_token_account: Box<InterfaceAccount<'info, TokenAccount>>,
    /// Pyth price feed account
    pub price_update: Account<'info, PriceUpdateV2>,
    #[account(address = derive_mxe_pda!())]
    pub mxe_account: Account<'info, MXEAccount>,
    #[account(
        mut,
        address = derive_mempool_pda!()
    )]
    /// CHECK: mempool_account, checked by the arcium program.
    pub mempool_account: UncheckedAccount<'info>,
    #[account(
        mut,
        address = derive_execpool_pda!()
    )]
    /// CHECK: executing_pool, checked by the arcium program.
    pub executing_pool: UncheckedAccount<'info>,
    #[account(
        mut,
        address = derive_comp_pda!(computation_offset)
    )]
    /// CHECK: computation_account, checked by the arcium program.
    pub computation_account: UncheckedAccount<'info>,
    #[account(
        address = derive_comp_def_pda!(COMP_DEF_OFFSET_BORROW_ENCRYPTED)
    )]
    pub comp_def_account: Account<'info, ComputationDefinitionAccount>,
    #[account(
        mut,
        address = derive_cluster_pda!(mxe_account, ErrorCode::ClusterNotSet)
    )]
    pub cluster_account: Account<'info, Cluster>,
    #[account(
        mut,
        address = ARCIUM_FEE_POOL_ACCOUNT_ADDRESS,
    )]
    pub pool_account: Account<'info, FeePool>,
    #[account(
        address = ARCIUM_CLOCK_ACCOUNT_ADDRESS
    )]
    pub clock_account: Account<'info, ClockAccount>,
    pub token_program: Interface<'info, TokenInterface>,
    pub associated_token_program: Program<'info, AssociatedToken>,
    pub system_program: Program<'info, System>,
    pub arcium_program: Program<'info, Arcium>,
}

#[callback_accounts("borrow_encrypted")]
#[derive(Accounts)]
pub struct BorrowEncryptedCallback<'info> {
    pub arcium_program: Program<'info, Arcium>,
    #[account(
        address = derive_comp_def_pda!(COMP_DEF_OFFSET_BORROW_ENCRYPTED)
    )]
    pub comp_def_account: Account<'info, ComputationDefinitionAccount>,
    #[account(address = ::anchor_lang::solana_program::sysvar::instructions::ID)]
    /// CHECK: instructions_sysvar, enforced by address check above
    pub instructions_sysvar: AccountInfo<'info>,
    #[account(mut)]
    pub bank: Account<'info, Bank>,
    #[account(mut)]
    pub user_account: Account<'info, User>,
    #[account(mut)]
    /// CHECK: bank_token_account passed in callback for token transfer
    pub bank_token_account: AccountInfo<'info>,
    #[account(mut)]
    /// CHECK: user_token_account passed in callback for token transfer
    pub user_token_account: AccountInfo<'info>,
    /// CHECK: mint passed in callback for transfer
    pub mint: AccountInfo<'info>,
    /// CHECK: token_program passed in callback for transfer
    pub token_program: AccountInfo<'info>,
}



#[init_computation_definition_accounts("repay_encrypted", payer)]
#[derive(Accounts)]
pub struct InitRepayCompDef<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(
        mut,
        address = derive_mxe_pda!()
    )]
    pub mxe_account: Box<Account<'info, MXEAccount>>,
    #[account(mut)]
    /// CHECK: comp_def_account, checked by arcium program.
    pub comp_def_account: UncheckedAccount<'info>,
    pub arcium_program: Program<'info, Arcium>,
    pub system_program: Program<'info, System>,
}

#[queue_computation_accounts("repay_encrypted", signer)]
#[derive(Accounts)]
#[instruction(computation_offset: u64)]
pub struct RepayUsdcEncrypted<'info> {
    #[account(mut)]
    pub signer: Signer<'info>,
    pub mint: Box<InterfaceAccount<'info, Mint>>,
    #[account(
        init_if_needed,
        space = 9,
        payer = signer,
        seeds = [&SIGN_PDA_SEED],
        bump,
        address = derive_sign_pda!(),
    )]
    pub sign_pda_account: Account<'info, SignerAccount>,
    #[account(
        mut,
        seeds = [mint.key().as_ref()],
        bump,
    )]
    pub bank: Box<Account<'info, Bank>>,
    #[account(
        mut,
        seeds = [b"treasury", mint.key().as_ref()],
        bump,
    )]
    pub bank_token_account: Box<InterfaceAccount<'info, TokenAccount>>,
    #[account(
        mut,
        seeds = [signer.key().as_ref()],
        bump,
    )]
    pub user_account: Box<Account<'info, User>>,
    #[account(
        mut,
        associated_token::mint = mint,
        associated_token::authority = signer,
        associated_token::token_program = token_program,
    )]
    pub user_token_account: Box<InterfaceAccount<'info, TokenAccount>>,
    /// Pyth price feed account
    pub price_update: Account<'info, PriceUpdateV2>,
    #[account(address = derive_mxe_pda!())]
    pub mxe_account: Account<'info, MXEAccount>,
    #[account(
        mut,
        address = derive_mempool_pda!()
    )]
    /// CHECK: mempool_account, checked by the arcium program.
    pub mempool_account: UncheckedAccount<'info>,
    #[account(
        mut,
        address = derive_execpool_pda!()
    )]
    /// CHECK: executing_pool, checked by the arcium program.
    pub executing_pool: UncheckedAccount<'info>,
    #[account(
        mut,
        address = derive_comp_pda!(computation_offset)
    )]
    /// CHECK: computation_account, checked by the arcium program.
    pub computation_account: UncheckedAccount<'info>,
    #[account(
        address = derive_comp_def_pda!(COMP_DEF_OFFSET_REPAY_ENCRYPTED)
    )]
    pub comp_def_account: Account<'info, ComputationDefinitionAccount>,
    #[account(
        mut,
        address = derive_cluster_pda!(mxe_account, ErrorCode::ClusterNotSet)
    )]
    pub cluster_account: Account<'info, Cluster>,
    #[account(
        mut,
        address = ARCIUM_FEE_POOL_ACCOUNT_ADDRESS,
    )]
    pub pool_account: Account<'info, FeePool>,
    #[account(
        address = ARCIUM_CLOCK_ACCOUNT_ADDRESS
    )]
    pub clock_account: Account<'info, ClockAccount>,
    pub token_program: Interface<'info, TokenInterface>,
    pub associated_token_program: Program<'info, AssociatedToken>,
    pub system_program: Program<'info, System>,
    pub arcium_program: Program<'info, Arcium>,
}

#[callback_accounts("repay_encrypted")]
#[derive(Accounts)]
pub struct RepayEncryptedCallback<'info> {
    pub arcium_program: Program<'info, Arcium>,
    #[account(
        address = derive_comp_def_pda!(COMP_DEF_OFFSET_REPAY_ENCRYPTED)
    )]
    pub comp_def_account: Account<'info, ComputationDefinitionAccount>,
    #[account(address = ::anchor_lang::solana_program::sysvar::instructions::ID)]
    /// CHECK: instructions_sysvar, enforced by address check above
    pub instructions_sysvar: AccountInfo<'info>,
    #[account(mut)]
    pub bank: Account<'info, Bank>,
    #[account(mut)]
    pub user_account: Account<'info, User>,
}



#[init_computation_definition_accounts("liquidate_encrypted", payer)]
#[derive(Accounts)]
pub struct InitLiquidateCompDef<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(
        mut,
        address = derive_mxe_pda!()
    )]
    pub mxe_account: Box<Account<'info, MXEAccount>>,
    #[account(mut)]
    /// CHECK: comp_def_account, checked by arcium program.
    pub comp_def_account: UncheckedAccount<'info>,
    pub arcium_program: Program<'info, Arcium>,
    pub system_program: Program<'info, System>,
}

#[queue_computation_accounts("liquidate_encrypted", liquidator)]
#[derive(Accounts)]
#[instruction(computation_offset: u64)]
pub struct LiquidateEncrypted<'info> {
    #[account(mut)]
    pub liquidator: Signer<'info>,
    #[account(
        init_if_needed,
        space = 9,
        payer = liquidator,
        seeds = [&SIGN_PDA_SEED],
        bump,
        address = derive_sign_pda!(),
    )]
    pub sign_pda_account: Account<'info, SignerAccount>,
    /// Pyth price feed account
    pub price_update: Account<'info, PriceUpdateV2>,
    pub collateral_mint: Box<InterfaceAccount<'info, Mint>>,
    pub borrowed_mint: Box<InterfaceAccount<'info, Mint>>,
    #[account(
        mut,
        seeds = [collateral_mint.key().as_ref()],
        bump,
    )]
    pub collateral_bank: Box<Account<'info, Bank>>,
    #[account(
        mut,
        seeds = [b"treasury", collateral_mint.key().as_ref()],
        bump,
    )]
    pub collateral_bank_token_account: Box<InterfaceAccount<'info, TokenAccount>>,
    #[account(
        mut,
        seeds = [borrowed_mint.key().as_ref()],
        bump,
    )]
    pub borrowed_bank: Box<Account<'info, Bank>>,
    #[account(
        mut,
        seeds = [b"treasury", borrowed_mint.key().as_ref()],
        bump,
    )]
    pub borrowed_bank_token_account: Box<InterfaceAccount<'info, TokenAccount>>,
    /// The user being liquidated
    #[account(mut)]
    pub user_account: Box<Account<'info, User>>,
    #[account(
        init_if_needed,
        payer = liquidator,
        associated_token::mint = collateral_mint,
        associated_token::authority = liquidator,
        associated_token::token_program = token_program,
    )]
    pub liquidator_collateral_token_account: Box<InterfaceAccount<'info, TokenAccount>>,
    #[account(
        mut,
        associated_token::mint = borrowed_mint,
        associated_token::authority = liquidator,
        associated_token::token_program = token_program,
    )]
    pub liquidator_borrowed_token_account: Box<InterfaceAccount<'info, TokenAccount>>,
    #[account(address = derive_mxe_pda!())]
    pub mxe_account: Account<'info, MXEAccount>,
    #[account(
        mut,
        address = derive_mempool_pda!()
    )]
    /// CHECK: mempool_account, checked by the arcium program.
    pub mempool_account: UncheckedAccount<'info>,
    #[account(
        mut,
        address = derive_execpool_pda!()
    )]
    /// CHECK: executing_pool, checked by the arcium program.
    pub executing_pool: UncheckedAccount<'info>,
    #[account(
        mut,
        address = derive_comp_pda!(computation_offset)
    )]
    /// CHECK: computation_account, checked by the arcium program.
    pub computation_account: UncheckedAccount<'info>,
    #[account(
        address = derive_comp_def_pda!(COMP_DEF_OFFSET_LIQUIDATE_ENCRYPTED)
    )]
    pub comp_def_account: Account<'info, ComputationDefinitionAccount>,
    #[account(
        mut,
        address = derive_cluster_pda!(mxe_account, ErrorCode::ClusterNotSet)
    )]
    pub cluster_account: Account<'info, Cluster>,
    #[account(
        mut,
        address = ARCIUM_FEE_POOL_ACCOUNT_ADDRESS,
    )]
    pub pool_account: Account<'info, FeePool>,
    #[account(
        address = ARCIUM_CLOCK_ACCOUNT_ADDRESS
    )]
    pub clock_account: Account<'info, ClockAccount>,
    pub token_program: Interface<'info, TokenInterface>,
    pub associated_token_program: Program<'info, AssociatedToken>,
    pub system_program: Program<'info, System>,
    pub arcium_program: Program<'info, Arcium>,
}

#[callback_accounts("liquidate_encrypted")]
#[derive(Accounts)]
pub struct LiquidateEncryptedCallback<'info> {
    pub arcium_program: Program<'info, Arcium>,
    #[account(
        address = derive_comp_def_pda!(COMP_DEF_OFFSET_LIQUIDATE_ENCRYPTED)
    )]
    pub comp_def_account: Account<'info, ComputationDefinitionAccount>,
    #[account(address = ::anchor_lang::solana_program::sysvar::instructions::ID)]
    /// CHECK: instructions_sysvar, enforced by address check above
    pub instructions_sysvar: AccountInfo<'info>,
    #[account(mut)]
    pub collateral_bank: Account<'info, Bank>,
    #[account(mut)]
    pub borrowed_bank: Account<'info, Bank>,
    #[account(mut)]
    pub user_account: Account<'info, User>,
    #[account(mut)]
    /// CHECK: collateral_bank_token_account passed in callback
    pub collateral_bank_token_account: AccountInfo<'info>,
    #[account(mut)]
    /// CHECK: borrowed_bank_token_account passed in callback
    pub borrowed_bank_token_account: AccountInfo<'info>,
    #[account(mut)]
    /// CHECK: liquidator_collateral_token_account passed in callback
    pub liquidator_collateral_token_account: AccountInfo<'info>,
    #[account(mut)]
    /// CHECK: liquidator_borrowed_token_account passed in callback
    pub liquidator_borrowed_token_account: AccountInfo<'info>,
    /// CHECK: collateral_mint passed in callback
    pub collateral_mint: AccountInfo<'info>,
    /// CHECK: borrowed_mint passed in callback
    pub borrowed_mint: AccountInfo<'info>,
    /// CHECK: token_program passed in callback
    pub token_program: AccountInfo<'info>,
}



#[init_computation_definition_accounts("accrue_interest_encrypted", payer)]
#[derive(Accounts)]
pub struct InitAccrueInterestCompDef<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(
        mut,
        address = derive_mxe_pda!()
    )]
    pub mxe_account: Box<Account<'info, MXEAccount>>,
    #[account(mut)]
    /// CHECK: comp_def_account, checked by arcium program.
    pub comp_def_account: UncheckedAccount<'info>,
    pub arcium_program: Program<'info, Arcium>,
    pub system_program: Program<'info, System>,
}

#[queue_computation_accounts("accrue_interest_encrypted", signer)]
#[derive(Accounts)]
#[instruction(computation_offset: u64)]
pub struct AccrueInterestEncrypted<'info> {
    #[account(mut)]
    pub signer: Signer<'info>,
    pub mint: Box<InterfaceAccount<'info, Mint>>,
    #[account(
        init_if_needed,
        space = 9,
        payer = signer,
        seeds = [&SIGN_PDA_SEED],
        bump,
        address = derive_sign_pda!(),
    )]
    pub sign_pda_account: Account<'info, SignerAccount>,
    #[account(
        mut,
        seeds = [mint.key().as_ref()],
        bump,
    )]
    pub bank: Box<Account<'info, Bank>>,
    #[account(
        mut,
        seeds = [signer.key().as_ref()],
        bump,
    )]
    pub user_account: Box<Account<'info, User>>,
    #[account(address = derive_mxe_pda!())]
    pub mxe_account: Account<'info, MXEAccount>,
    #[account(
        mut,
        address = derive_mempool_pda!()
    )]
    /// CHECK: mempool_account, checked by the arcium program.
    pub mempool_account: UncheckedAccount<'info>,
    #[account(
        mut,
        address = derive_execpool_pda!()
    )]
    /// CHECK: executing_pool, checked by the arcium program.
    pub executing_pool: UncheckedAccount<'info>,
    #[account(
        mut,
        address = derive_comp_pda!(computation_offset)
    )]
    /// CHECK: computation_account, checked by the arcium program.
    pub computation_account: UncheckedAccount<'info>,
    #[account(
        address = derive_comp_def_pda!(COMP_DEF_OFFSET_ACCRUE_INTEREST_ENCRYPTED)
    )]
    pub comp_def_account: Account<'info, ComputationDefinitionAccount>,
    #[account(
        mut,
        address = derive_cluster_pda!(mxe_account, ErrorCode::ClusterNotSet)
    )]
    pub cluster_account: Account<'info, Cluster>,
    #[account(
        mut,
        address = ARCIUM_FEE_POOL_ACCOUNT_ADDRESS,
    )]
    pub pool_account: Account<'info, FeePool>,
    #[account(
        address = ARCIUM_CLOCK_ACCOUNT_ADDRESS
    )]
    pub clock_account: Account<'info, ClockAccount>,
    pub system_program: Program<'info, System>,
    pub arcium_program: Program<'info, Arcium>,
}

#[callback_accounts("accrue_interest_encrypted")]
#[derive(Accounts)]
pub struct AccrueInterestEncryptedCallback<'info> {
    pub arcium_program: Program<'info, Arcium>,
    #[account(
        address = derive_comp_def_pda!(COMP_DEF_OFFSET_ACCRUE_INTEREST_ENCRYPTED)
    )]
    pub comp_def_account: Account<'info, ComputationDefinitionAccount>,
    #[account(address = ::anchor_lang::solana_program::sysvar::instructions::ID)]
    /// CHECK: instructions_sysvar, enforced by address check above
    pub instructions_sysvar: AccountInfo<'info>,
    #[account(mut)]
    pub bank: Account<'info, Bank>,
    #[account(mut)]
    pub user_account: Account<'info, User>,
}



#[derive(Accounts)]
pub struct InitBank<'info> {
    #[account(mut)]
    pub signer: Signer<'info>,
    pub mint: InterfaceAccount<'info, Mint>,
    #[account(
        init, 
        space = 8 + Bank::INIT_SPACE, 
        payer = signer,
        seeds = [mint.key().as_ref()],
        bump, 
    )]
    pub bank: Account<'info, Bank>,
    #[account(
        init, 
        token::mint = mint, 
        token::authority = bank_token_account,
        payer = signer,
        seeds = [b"treasury", mint.key().as_ref()],
        bump,
    )]
    pub bank_token_account: InterfaceAccount<'info, TokenAccount>,
    pub token_program: Interface<'info, TokenInterface>, 
    pub system_program: Program <'info, System>,
}


#[derive(Accounts)]
pub struct InitUser<'info> {
    #[account(mut)]
    pub signer: Signer<'info>,
    #[account(
        init,
        payer = signer, 
        space = 8 + User::INIT_SPACE,
        seeds = [signer.key().as_ref()],
        bump,
    )]
    pub user_account: Account<'info, User>,
    pub system_program: Program <'info, System>,
}

