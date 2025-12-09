use anchor_lang::prelude::*;
use arcium_anchor::prelude::*;
use arcium_client::idl::arcium::types::{CallbackAccount, CircuitSource, OffChainCircuitSource};
use anchor_spl::{
    token_interface::{self, TransferChecked},
};
use crate::{
    error::ErrorCode,
    constants::wsol_mint,
    InitWithdrawCompDef, 
    WithdrawEncryptedCallback, 
    WithdrawEncryptedOutput, 
    WithdrawEvent, 
    WithdrawUsdcEncrypted
};

pub fn init_withdraw_comp_def(ctx: Context<InitWithdrawCompDef>) -> Result<()> {
        init_comp_def(
            ctx.accounts,
            0,
            Some(CircuitSource::OffChain(OffChainCircuitSource {
                source: "https://indigo-deliberate-leech-195.mypinata.cloud/ipfs/bafybeife53r6ezi3asgkir7fhzh2ctqq46gu7btgcndmyj3wouxwwya3mm".to_string(),
                hash: [0; 32],
            })),
            None,
        )?;
        Ok(())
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
        // Record the PDA bump so Arcium can sign when queueing the computation.
        ctx.accounts.sign_pda_account.bump = ctx.bumps.sign_pda_account;

        let args = vec![
            Argument::PlaintextU64(amount),
            Argument::ArcisPubkey(pub_key),
            Argument::PlaintextU128(nonce),
            Argument::EncryptedU64(total_deposits_ciphertext),
            Argument::EncryptedU64(total_deposit_shares_ciphertext),
            Argument::EncryptedU64(user_deposited_ciphertext),
            Argument::EncryptedU64(user_deposit_shares_ciphertext),
        ];

        queue_computation(
            ctx.accounts,
            computation_offset,
            args,
            None,
            vec![WithdrawEncryptedCallback::callback_ix(&[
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

        // Transfer tokens from bank to user AFTER queueing computation
        // The callback will update the encrypted state
        let mint_key = ctx.accounts.mint.key();
        let signer_seeds: &[&[&[u8]]] = &[&[
            b"treasury",
            mint_key.as_ref(),
            &[ctx.bumps.bank_token_account],
        ]];

        let transfer_accounts = TransferChecked {
            from: ctx.accounts.bank_token_account.to_account_info(),
            mint: ctx.accounts.mint.to_account_info(),
            to: ctx.accounts.user_token_account.to_account_info(),
            authority: ctx.accounts.bank_token_account.to_account_info(),
        };
        let cpi_program = ctx.accounts.token_program.to_account_info();
        let cpi_ctx = CpiContext::new_with_signer(cpi_program, transfer_accounts, signer_seeds);
        token_interface::transfer_checked(cpi_ctx, amount, ctx.accounts.mint.decimals)?;

        Ok(())
}

pub fn withdraw_encrypted_callback(
        ctx: Context<WithdrawEncryptedCallback>,
        output: ComputationOutputs<WithdrawEncryptedOutput>,
    ) -> Result<()> {
        let encrypted = match output {
            ComputationOutputs::Success(WithdrawEncryptedOutput { field_0 }) => field_0,
            _ => return Err(ErrorCode::AbortedComputation.into()),
        };

        let bank = &mut ctx.accounts.bank;
        let user = &mut ctx.accounts.user_account;

        // Update bank totals (same regardless of asset)
        bank.total_deposits = encrypted.ciphertexts[0];
        bank.total_deposit_shares = encrypted.ciphertexts[1];

        // Check which asset this bank is for and update correct user fields
        if bank.mint_address == wsol_mint() {
            // SOL withdrawal
            user.deposited_sol = encrypted.ciphertexts[2];
            user.deposited_sol_shares = encrypted.ciphertexts[3];
        } else {
            // USDC withdrawal (or any other token)
            user.deposited_usdc = encrypted.ciphertexts[2];
            user.deposited_usdc_shares = encrypted.ciphertexts[3];
        }
        user.last_updated = Clock::get()?.unix_timestamp;

        emit!(WithdrawEvent {
            total_deposits: encrypted.ciphertexts[0],
            total_deposit_shares: encrypted.ciphertexts[1],
            user_deposited: encrypted.ciphertexts[2],
            user_deposit_shares: encrypted.ciphertexts[3],
            nonce: encrypted.nonce.to_le_bytes(),
        });

        Ok(())
}
