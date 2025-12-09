use anchor_lang::prelude::*;
use arcium_anchor::prelude::*;
use arcium_client::idl::arcium::types::{CallbackAccount, CircuitSource, OffChainCircuitSource};
use pyth_solana_receiver_sdk::price_update::get_feed_id_from_hex;
use anchor_spl::token_interface::{self, TransferChecked};
use crate::{
    error::ErrorCode,
    BorrowEncryptedCallback, 
    BorrowEncryptedOutput, 
    BorrowEvent, 
    BorrowUsdcEncrypted, 
    InitBorrowCompDef, 
    constants::{MAXIMUM_AGE, SOL_USD_FEED_ID, USDC_USD_FEED_ID, wsol_mint}
};

pub fn init_borrow_comp_def(ctx: Context<InitBorrowCompDef>) -> Result<()> {
    init_comp_def(
        ctx.accounts,
        0,
        Some(CircuitSource::OffChain(OffChainCircuitSource {
            source: "https://indigo-deliberate-leech-195.mypinata.cloud/ipfs/bafybeifturbdhgjbflzlypwxwuwa6g4dvsap2i62xapb6zqginvlprj6fq".to_string(),
            hash: [0; 32],
        })),
        None,
    )?;
    Ok(())
}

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
    // Get price from Pyth oracle
    let price_update = &ctx.accounts.price_update;
    
    // Get collateral price (USDC in this case)
    let usdc_feed_id = get_feed_id_from_hex(USDC_USD_FEED_ID)?;
    let usdc_price_data = price_update.get_price_no_older_than(
        &Clock::get()?,
        MAXIMUM_AGE,
        &usdc_feed_id,
    )?;
    
    // Get borrow asset price (SOL in this case - borrowing SOL against USDC collateral)
    let sol_feed_id = get_feed_id_from_hex(SOL_USD_FEED_ID)?;
    let sol_price_data = price_update.get_price_no_older_than(
        &Clock::get()?,
        MAXIMUM_AGE,
        &sol_feed_id,
    )?;

    // Convert prices to u64 (Pyth prices are i64 with exponent)
    let collateral_price = usdc_price_data.price.unsigned_abs();
    let borrow_asset_price = sol_price_data.price.unsigned_abs();

    // Get max LTV from bank
    let max_ltv = ctx.accounts.bank.max_ltv;

    // Record the PDA bump so Arcium can sign when queueing the computation
    ctx.accounts.sign_pda_account.bump = ctx.bumps.sign_pda_account;

    let args = vec![
        Argument::PlaintextU64(amount),
        Argument::PlaintextU64(collateral_price),
        Argument::PlaintextU64(borrow_asset_price),
        Argument::PlaintextU64(max_ltv),
        Argument::ArcisPubkey(pub_key),
        Argument::PlaintextU128(nonce),
        Argument::EncryptedU64(user_deposited_collateral_ciphertext),
        Argument::EncryptedU64(user_borrowed_ciphertext),
        Argument::EncryptedU64(user_borrowed_shares_ciphertext),
        Argument::EncryptedU64(total_borrowed_ciphertext),
        Argument::EncryptedU64(total_borrowed_shares_ciphertext),
    ];

    // Pass token accounts to callback for transfer after LTV validation
    queue_computation(
        ctx.accounts,
        computation_offset,
        args,
        None,
        vec![BorrowEncryptedCallback::callback_ix(&[
            CallbackAccount {
                pubkey: ctx.accounts.bank.key(),
                is_writable: true,
            },
            CallbackAccount {
                pubkey: ctx.accounts.user_account.key(),
                is_writable: true,
            },
            CallbackAccount {
                pubkey: ctx.accounts.bank_token_account.key(),
                is_writable: true,
            },
            CallbackAccount {
                pubkey: ctx.accounts.user_token_account.key(),
                is_writable: true,
            },
            CallbackAccount {
                pubkey: ctx.accounts.mint.key(),
                is_writable: false,
            },
            CallbackAccount {
                pubkey: ctx.accounts.token_program.key(),
                is_writable: false,
            },
        ])],
        1,
    )?;

    // NOTE: Token transfer moved to callback - happens AFTER LTV validation in MXE
    // The callback will receive the revealed borrow_allowed and actual_borrow_amount
    // and only transfer if borrow was approved

    Ok(())
}

pub fn borrow_encrypted_callback(
    ctx: Context<BorrowEncryptedCallback>,
    output: ComputationOutputs<BorrowEncryptedOutput>,
) -> Result<()> {
    let result = match output {
        ComputationOutputs::Success(BorrowEncryptedOutput { field_0 }) => field_0,
        _ => return Err(ErrorCode::AbortedComputation.into()),
    };

    // New output structure with revealed values:
    // field_0: u64 - borrow_allowed (PLAINTEXT - 1 if allowed, 0 if LTV exceeded)
    // field_1: u64 - actual_borrow_amount (PLAINTEXT - amount to transfer, 0 if not allowed)
    // field_2: encrypted struct with 5 ciphertexts:
    //   [0] new_user_borrowed
    //   [1] new_user_borrowed_shares
    //   [2] new_total_borrowed
    //   [3] new_total_borrowed_shares
    //   [4] health_factor

    let borrow_allowed = result.field_0;
    let actual_borrow_amount = result.field_1;
    let encrypted_state = &result.field_2;

    // Check if borrow was allowed by the circuit's LTV check
    if borrow_allowed == 0 {
        return Err(ErrorCode::LTVExceeded.into());
    }

    let bank = &mut ctx.accounts.bank;
    let user = &mut ctx.accounts.user_account;

    // Update bank's total borrowed state (same regardless of asset)
    bank.total_borrowed = encrypted_state.ciphertexts[2];
    bank.total_borrowed_shares = encrypted_state.ciphertexts[3];

    // Check which asset this bank is for and update correct user fields
    if bank.mint_address == wsol_mint() {
        // SOL borrow
        user.borrowed_sol = encrypted_state.ciphertexts[0];
        user.borrowed_sol_shares = encrypted_state.ciphertexts[1];
    } else {
        // USDC borrow (or any other token)
        user.borrowed_usdc = encrypted_state.ciphertexts[0];
        user.borrowed_usdc_shares = encrypted_state.ciphertexts[1];
    }
    
    // Update user's health factor
    user.health_factor = encrypted_state.ciphertexts[4];
    user.last_updated = Clock::get()?.unix_timestamp;

    // Transfer tokens from bank to user using revealed amount
    // The transfer only happens if borrow was allowed (LTV check passed)
    if actual_borrow_amount > 0 {
        // Get mint key for PDA seeds
        let mint_key = ctx.accounts.mint.key();
        
        // Find the bump for the bank_token_account PDA
        let (_, bump) = Pubkey::find_program_address(
            &[b"treasury", mint_key.as_ref()],
            &crate::ID,
        );
        
        let signer_seeds: &[&[&[u8]]] = &[&[
            b"treasury",
            mint_key.as_ref(),
            &[bump],
        ]];

        // Get decimals from mint account data
        // The mint is passed as AccountInfo, so we need to deserialize
        let mint_data = ctx.accounts.mint.try_borrow_data()?;
        let decimals = mint_data[44]; // Decimals is at offset 44 in SPL Token mint

        let transfer_accounts = TransferChecked {
            from: ctx.accounts.bank_token_account.to_account_info(),
            mint: ctx.accounts.mint.to_account_info(),
            to: ctx.accounts.user_token_account.to_account_info(),
            authority: ctx.accounts.bank_token_account.to_account_info(),
        };
        
        token_interface::transfer_checked(
            CpiContext::new_with_signer(
                ctx.accounts.token_program.to_account_info(),
                transfer_accounts,
                signer_seeds,
            ),
            actual_borrow_amount,
            decimals,
        )?;
    }

    emit!(BorrowEvent {
        borrow_allowed,
        actual_borrow_amount,
        user_borrowed: encrypted_state.ciphertexts[0],
        user_borrowed_shares: encrypted_state.ciphertexts[1],
        total_borrowed: encrypted_state.ciphertexts[2],
        total_borrowed_shares: encrypted_state.ciphertexts[3],
        health_factor: encrypted_state.ciphertexts[4],
        nonce: encrypted_state.nonce.to_le_bytes(),
    });

    Ok(())
}

