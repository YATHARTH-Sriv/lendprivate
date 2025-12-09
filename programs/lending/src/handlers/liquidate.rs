use anchor_lang::prelude::*;
use arcium_anchor::prelude::*;
use arcium_client::idl::arcium::types::{CallbackAccount, CircuitSource, OffChainCircuitSource};
use pyth_solana_receiver_sdk::price_update::get_feed_id_from_hex;
use crate::{
    error::ErrorCode,
    InitLiquidateCompDef,
    LiquidateEncryptedCallback,
    LiquidateEncryptedOutput,
    LiquidateEvent,
    LiquidateEncrypted,
    constants::{MAXIMUM_AGE, SOL_USD_FEED_ID, USDC_USD_FEED_ID}
};

pub fn init_liquidate_comp_def(ctx: Context<InitLiquidateCompDef>) -> Result<()> {
    init_comp_def(
        ctx.accounts,
        0,
        Some(CircuitSource::OffChain(OffChainCircuitSource {
            source: "https://indigo-deliberate-leech-195.mypinata.cloud/ipfs/bafybeic4j6plkzwz5bgvj3gkb6ba6z4bn4qt3tos4ya6p2wtnvza2kl4eu".to_string(),
            hash: [0; 32],
        })),
        None,
    )?;
    Ok(())
}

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
    // Get prices from Pyth oracle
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

    // Get liquidation parameters from bank
    let liquidation_threshold = ctx.accounts.collateral_bank.liquidation_threshold;
    let liquidation_close_factor = ctx.accounts.collateral_bank.liquidation_close_factor;
    let liquidation_bonus = ctx.accounts.collateral_bank.liquidation_bonus;

    // Record the PDA bump so Arcium can sign when queueing the computation
    ctx.accounts.sign_pda_account.bump = ctx.bumps.sign_pda_account;

    // Build args in the order the circuit expects:
    // liquidate_encrypted(collateral_price, borrow_asset_price, liquidation_threshold, 
    //                     liquidation_close_factor, liquidation_bonus, input_ctxt)
    let args = vec![
        Argument::PlaintextU64(collateral_price),
        Argument::PlaintextU64(borrow_asset_price),
        Argument::PlaintextU64(liquidation_threshold),
        Argument::PlaintextU64(liquidation_close_factor),
        Argument::PlaintextU64(liquidation_bonus),
        Argument::ArcisPubkey(pub_key),
        Argument::PlaintextU128(nonce),
        // LiquidateStateInput fields
        Argument::EncryptedU64(user_deposited_collateral_ciphertext),
        Argument::EncryptedU64(user_collateral_shares_ciphertext),
        Argument::EncryptedU64(user_borrowed_ciphertext),
        Argument::EncryptedU64(user_borrowed_shares_ciphertext),
        Argument::EncryptedU64(total_deposits_ciphertext),
        Argument::EncryptedU64(total_deposit_shares_ciphertext),
        Argument::EncryptedU64(total_borrowed_ciphertext),
        Argument::EncryptedU64(total_borrowed_shares_ciphertext),
    ];

    queue_computation(
        ctx.accounts,
        computation_offset,
        args,
        None,
        vec![LiquidateEncryptedCallback::callback_ix(&[
            CallbackAccount {
                pubkey: ctx.accounts.collateral_bank.key(),
                is_writable: true,
            },
            CallbackAccount {
                pubkey: ctx.accounts.borrowed_bank.key(),
                is_writable: true,
            },
            CallbackAccount {
                pubkey: ctx.accounts.user_account.key(),
                is_writable: true,
            },
            CallbackAccount {
                pubkey: ctx.accounts.collateral_bank_token_account.key(),
                is_writable: true,
            },
            CallbackAccount {
                pubkey: ctx.accounts.borrowed_bank_token_account.key(),
                is_writable: true,
            },
            CallbackAccount {
                pubkey: ctx.accounts.liquidator_collateral_token_account.key(),
                is_writable: true,
            },
            CallbackAccount {
                pubkey: ctx.accounts.liquidator_borrowed_token_account.key(),
                is_writable: true,
            },
            CallbackAccount {
                pubkey: ctx.accounts.collateral_mint.key(),
                is_writable: false,
            },
            CallbackAccount {
                pubkey: ctx.accounts.borrowed_mint.key(),
                is_writable: false,
            },
            CallbackAccount {
                pubkey: ctx.accounts.token_program.key(),
                is_writable: false,
            },
        ])],
        1,
    )?;

    Ok(())
}

pub fn liquidate_encrypted_callback(
    ctx: Context<LiquidateEncryptedCallback>,
    output: ComputationOutputs<LiquidateEncryptedOutput>,
) -> Result<()> {
    let result = match output {
        ComputationOutputs::Success(LiquidateEncryptedOutput { field_0 }) => field_0,
        _ => return Err(ErrorCode::AbortedComputation.into()),
    };

    // Output structure after .reveal() changes:
    // field_0: u64 - liquidation_allowed (PLAINTEXT - revealed)
    // field_1: u64 - collateral_to_seize (PLAINTEXT - revealed)  
    // field_2: u64 - debt_to_repay (PLAINTEXT - revealed)
    // field_3: encrypted struct with 9 ciphertexts:
    //   [0] new_user_collateral
    //   [1] new_user_collateral_shares
    //   [2] new_user_borrowed
    //   [3] new_user_borrowed_shares
    //   [4] new_total_deposits
    //   [5] new_total_deposit_shares
    //   [6] new_total_borrowed
    //   [7] new_total_borrowed_shares
    //   [8] new_health_factor

    let liquidation_allowed = result.field_0;
    let collateral_to_seize = result.field_1;
    let debt_to_repay = result.field_2;
    let encrypted_state = &result.field_3;

    // Check if liquidation was allowed by the circuit
    if liquidation_allowed == 0 {
        return Err(ErrorCode::LiquidationNotAllowed.into());
    }

    let collateral_bank = &mut ctx.accounts.collateral_bank;
    let borrowed_bank = &mut ctx.accounts.borrowed_bank;
    let user = &mut ctx.accounts.user_account;

    // Update user state from encrypted outputs
    user.deposited_usdc = encrypted_state.ciphertexts[0];           // new_user_collateral
    user.deposited_usdc_shares = encrypted_state.ciphertexts[1];    // new_user_collateral_shares
    user.borrowed_usdc = encrypted_state.ciphertexts[2];            // new_user_borrowed
    user.borrowed_usdc_shares = encrypted_state.ciphertexts[3];     // new_user_borrowed_shares
    user.health_factor = encrypted_state.ciphertexts[8];            // new_health_factor
    user.last_updated = Clock::get()?.unix_timestamp;

    // Update collateral bank state (deposits)
    collateral_bank.total_deposits = encrypted_state.ciphertexts[4];       // new_total_deposits
    collateral_bank.total_deposit_shares = encrypted_state.ciphertexts[5]; // new_total_deposit_shares
    collateral_bank.last_updated = Clock::get()?.unix_timestamp;

    // Update borrowed bank state
    borrowed_bank.total_borrowed = encrypted_state.ciphertexts[6];        // new_total_borrowed
    borrowed_bank.total_borrowed_shares = encrypted_state.ciphertexts[7]; // new_total_borrowed_shares
    borrowed_bank.last_updated = Clock::get()?.unix_timestamp;

    // NOTE: Token transfers for liquidation
    // The plaintext amounts (collateral_to_seize, debt_to_repay) are now available.
    // However, token transfers in the callback require additional architecture:
    // - Liquidator paying debt requires their signature (not available in callback)
    // - Bank transferring collateral requires PDA signing with bump
    // 
    // For production, implement either:
    // 1. A two-phase liquidation: first commit, then execute transfers
    // 2. Pre-authorized token delegation before calling liquidate
    //
    // The plaintext amounts are emitted in the event for off-chain tracking
    // and potential manual settlement.

    emit!(LiquidateEvent {
        liquidation_allowed,
        collateral_seized: collateral_to_seize,
        debt_repaid: debt_to_repay,
        user_collateral: encrypted_state.ciphertexts[0],
        user_collateral_shares: encrypted_state.ciphertexts[1],
        user_borrowed: encrypted_state.ciphertexts[2],
        user_borrowed_shares: encrypted_state.ciphertexts[3],
        total_deposits: encrypted_state.ciphertexts[4],
        total_deposit_shares: encrypted_state.ciphertexts[5],
        total_borrowed: encrypted_state.ciphertexts[6],
        total_borrowed_shares: encrypted_state.ciphertexts[7],
        health_factor: encrypted_state.ciphertexts[8],
        nonce: encrypted_state.nonce.to_le_bytes(),
    });

    Ok(())
}
