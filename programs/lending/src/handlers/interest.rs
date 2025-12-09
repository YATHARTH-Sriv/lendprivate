use anchor_lang::prelude::*;
use arcium_anchor::prelude::*;
use arcium_client::idl::arcium::types::{CallbackAccount, CircuitSource, OffChainCircuitSource};
use crate::{
    error::ErrorCode,
    InitAccrueInterestCompDef,
    AccrueInterestEncryptedCallback,
    AccrueInterestEncryptedOutput,
    AccrueInterestEvent,
    AccrueInterestEncrypted,
};

pub fn init_accrue_interest_comp_def(ctx: Context<InitAccrueInterestCompDef>) -> Result<()> {
    init_comp_def(
        ctx.accounts,
        0,
        Some(CircuitSource::OffChain(OffChainCircuitSource {
            source: "https://indigo-deliberate-leech-195.mypinata.cloud/ipfs/bafybeiak2de7rn6pghkbjaziiipke6prftv2eoxaomc7ltr3nhzs27zrdi".to_string(),
            hash: [0; 32],
        })),
        None,
    )?;
    Ok(())
}

/// Accrue interest on a user's borrowed position
/// 
/// This function calculates interest on encrypted borrowed amounts inside the MXE,
/// ensuring that the actual debt values remain private while still allowing
/// interest to accrue over time.
/// 
/// The interest calculation uses:
/// - interest_rate_bps: Annual rate in basis points (e.g., 500 = 5% APR)
/// - time_elapsed: Seconds since last accrual (calculated from last_updated timestamp)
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
    // Get interest rate from bank configuration
    let interest_rate_bps = ctx.accounts.bank.interest_rate;
    
    // Calculate time elapsed since last update
    let current_time = Clock::get()?.unix_timestamp;
    let last_updated = ctx.accounts.user_account.last_updated;
    
    // Ensure we don't have negative time (clock issues) or zero time
    let time_elapsed_seconds: u64 = if current_time > last_updated {
        (current_time - last_updated) as u64
    } else {
        0
    };

    // Get prices for health factor calculation
    // For simplicity, we use 1:1 pricing here. In production, use Pyth oracle.
    // TODO: Add Pyth price feed integration like borrow/repay
    let collateral_price: u64 = 1_000_000; // $1 with 6 decimals
    let borrow_asset_price: u64 = 1_000_000; // $1 with 6 decimals

    // Record the PDA bump so Arcium can sign when queueing the computation
    ctx.accounts.sign_pda_account.bump = ctx.bumps.sign_pda_account;

    // Build args in the order the circuit expects:
    // accrue_interest_encrypted(interest_rate_bps, time_elapsed_seconds, collateral_price, borrow_asset_price, input_ctxt)
    let args = vec![
        Argument::PlaintextU64(interest_rate_bps),
        Argument::PlaintextU64(time_elapsed_seconds),
        Argument::PlaintextU64(collateral_price),
        Argument::PlaintextU64(borrow_asset_price),
        Argument::ArcisPubkey(pub_key),
        Argument::PlaintextU128(nonce),
        // AccrueInterestStateInput fields
        Argument::EncryptedU64(total_borrowed_ciphertext),
        Argument::EncryptedU64(total_borrowed_shares_ciphertext),
        Argument::EncryptedU64(user_borrowed_ciphertext),
        Argument::EncryptedU64(user_borrowed_shares_ciphertext),
        Argument::EncryptedU64(user_deposited_collateral_ciphertext),
    ];

    queue_computation(
        ctx.accounts,
        computation_offset,
        args,
        None,
        vec![AccrueInterestEncryptedCallback::callback_ix(&[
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

pub fn accrue_interest_encrypted_callback(
    ctx: Context<AccrueInterestEncryptedCallback>,
    output: ComputationOutputs<AccrueInterestEncryptedOutput>,
) -> Result<()> {
    let encrypted = match output {
        ComputationOutputs::Success(AccrueInterestEncryptedOutput { field_0 }) => field_0,
        _ => return Err(ErrorCode::AbortedComputation.into()),
    };

    // Output indices based on AccrueInterestOutput struct order:
    // 0: new_total_borrowed
    // 1: new_total_borrowed_shares
    // 2: new_user_borrowed
    // 3: new_user_borrowed_shares
    // 4: new_health_factor
    // 5: interest_accrued

    let bank = &mut ctx.accounts.bank;
    let user = &mut ctx.accounts.user_account;

    // Update bank state with new total borrowed (includes accrued interest)
    bank.total_borrowed = encrypted.ciphertexts[0];
    bank.total_borrowed_shares = encrypted.ciphertexts[1];
    bank.last_updated = Clock::get()?.unix_timestamp;

    // Update user state with new borrowed amount (includes accrued interest)
    user.borrowed_usdc = encrypted.ciphertexts[2];
    user.borrowed_usdc_shares = encrypted.ciphertexts[3];
    user.health_factor = encrypted.ciphertexts[4];
    user.last_updated = Clock::get()?.unix_timestamp;

    emit!(AccrueInterestEvent {
        total_borrowed: encrypted.ciphertexts[0],
        total_borrowed_shares: encrypted.ciphertexts[1],
        user_borrowed: encrypted.ciphertexts[2],
        user_borrowed_shares: encrypted.ciphertexts[3],
        health_factor: encrypted.ciphertexts[4],
        interest_accrued: encrypted.ciphertexts[5],
        nonce: encrypted.nonce.to_le_bytes(),
    });

    Ok(())
}
