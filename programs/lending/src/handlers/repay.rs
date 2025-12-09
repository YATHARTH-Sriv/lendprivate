use anchor_lang::prelude::*;
use arcium_anchor::prelude::*;
use arcium_client::idl::arcium::types::{CallbackAccount, CircuitSource, OffChainCircuitSource};
use pyth_solana_receiver_sdk::price_update::get_feed_id_from_hex;
use anchor_spl::token_interface::{self, TransferChecked};
use crate::{
    error::ErrorCode,
    InitRepayCompDef,
    RepayEncryptedCallback,
    RepayEncryptedOutput,
    RepayEvent,
    RepayUsdcEncrypted,
    constants::{MAXIMUM_AGE, SOL_USD_FEED_ID, USDC_USD_FEED_ID, wsol_mint}
};

pub fn init_repay_comp_def(ctx: Context<InitRepayCompDef>) -> Result<()> {
    init_comp_def(
        ctx.accounts,
        0,
        Some(CircuitSource::OffChain(OffChainCircuitSource {
            source: "https://indigo-deliberate-leech-195.mypinata.cloud/ipfs/bafybeid3pqclxewv75rm43unjhzj4vdzptbhdurygv6gmq3wbdhkjhixmu".to_string(),
            hash: [0; 32],
        })),
        None,
    )?;
    Ok(())
}

pub fn repay_usdc_encrypted(
    ctx: Context<RepayUsdcEncrypted>,
    computation_offset: u64,
    amount: u64,
    pub_key: [u8; 32],
    nonce: u128,
    // Encrypted state inputs - order matches lib.rs instruction
    user_deposited_collateral_ciphertext: [u8; 32],
    user_borrowed_ciphertext: [u8; 32],
    user_borrowed_shares_ciphertext: [u8; 32],
    total_borrowed_ciphertext: [u8; 32],
    total_borrowed_shares_ciphertext: [u8; 32],
) -> Result<()> {
    // Transfer tokens from user to bank FIRST (repayment)
    let transfer_accounts = TransferChecked {
        from: ctx.accounts.user_token_account.to_account_info(),
        mint: ctx.accounts.mint.to_account_info(),
        to: ctx.accounts.bank_token_account.to_account_info(),
        authority: ctx.accounts.signer.to_account_info(),
    };
    let cpi_program = ctx.accounts.token_program.to_account_info();
    let cpi_ctx = CpiContext::new(cpi_program, transfer_accounts);
    token_interface::transfer_checked(cpi_ctx, amount, ctx.accounts.mint.decimals)?;

    // Get price from Pyth oracle for health factor calculation
    let price_update = &ctx.accounts.price_update;
    
    // Get collateral price (USDC)
    let usdc_feed_id = get_feed_id_from_hex(USDC_USD_FEED_ID)?;
    let usdc_price_data = price_update.get_price_no_older_than(
        &Clock::get()?,
        MAXIMUM_AGE,
        &usdc_feed_id,
    )?;
    
    // Get borrow asset price (SOL)
    let sol_feed_id = get_feed_id_from_hex(SOL_USD_FEED_ID)?;
    let sol_price_data = price_update.get_price_no_older_than(
        &Clock::get()?,
        MAXIMUM_AGE,
        &sol_feed_id,
    )?;

    let collateral_price = usdc_price_data.price.unsigned_abs();
    let borrow_asset_price = sol_price_data.price.unsigned_abs();

    // Record the PDA bump so Arcium can sign when queueing the computation
    ctx.accounts.sign_pda_account.bump = ctx.bumps.sign_pda_account;

    // Build args in the order the circuit expects:
    // repay_encrypted(repay_amount, collateral_price, borrow_asset_price, input_ctxt: Enc<Shared, RepayStateInput>)
    // RepayStateInput { user_borrowed, user_borrowed_shares, total_borrowed, total_borrowed_shares, user_deposited_collateral }
    let args = vec![
        Argument::PlaintextU64(amount),                                      // repay_amount
        Argument::PlaintextU64(collateral_price),                            // collateral_price
        Argument::PlaintextU64(borrow_asset_price),                          // borrow_asset_price
        Argument::ArcisPubkey(pub_key),                                      // pubkey for encryption
        Argument::PlaintextU128(nonce),                                      // nonce
        Argument::EncryptedU64(user_borrowed_ciphertext),                    // user_borrowed
        Argument::EncryptedU64(user_borrowed_shares_ciphertext),             // user_borrowed_shares
        Argument::EncryptedU64(total_borrowed_ciphertext),                   // total_borrowed
        Argument::EncryptedU64(total_borrowed_shares_ciphertext),            // total_borrowed_shares
        Argument::EncryptedU64(user_deposited_collateral_ciphertext),        // user_deposited_collateral
    ];

    queue_computation(
        ctx.accounts,
        computation_offset,
        args,
        None,
        vec![RepayEncryptedCallback::callback_ix(&[
            CallbackAccount {
                pubkey: ctx.accounts.bank.key(),
                is_writable: true,
            },
            CallbackAccount {
                pubkey: ctx.accounts.user_account.key(),
                is_writable: true,
            },
        ])],
        1,
    )?;

    Ok(())
}

pub fn repay_encrypted_callback(
    ctx: Context<RepayEncryptedCallback>,
    output: ComputationOutputs<RepayEncryptedOutput>,
) -> Result<()> {
    let encrypted = match output {
        ComputationOutputs::Success(RepayEncryptedOutput { field_0 }) => field_0,
        _ => return Err(ErrorCode::AbortedComputation.into()),
    };

    let bank = &mut ctx.accounts.bank;
    let user = &mut ctx.accounts.user_account;

    // Update bank's total borrowed state (same regardless of asset)
    bank.total_borrowed = encrypted.ciphertexts[2];
    bank.total_borrowed_shares = encrypted.ciphertexts[3];

    // Check which asset this bank is for and update correct user fields
    if bank.mint_address == wsol_mint() {
        // SOL repayment
        user.borrowed_sol = encrypted.ciphertexts[0];
        user.borrowed_sol_shares = encrypted.ciphertexts[1];
    } else {
        // USDC repayment (or any other token)
        user.borrowed_usdc = encrypted.ciphertexts[0];
        user.borrowed_usdc_shares = encrypted.ciphertexts[1];
    }
    
    // Update user's health factor
    user.health_factor = encrypted.ciphertexts[4];
    user.last_updated = Clock::get()?.unix_timestamp;

    emit!(RepayEvent {
        user_borrowed: encrypted.ciphertexts[0],
        user_borrowed_shares: encrypted.ciphertexts[1],
        total_borrowed: encrypted.ciphertexts[2],
        total_borrowed_shares: encrypted.ciphertexts[3],
        health_factor: encrypted.ciphertexts[4],
        nonce: encrypted.nonce.to_le_bytes(),
    });

    Ok(())
}
