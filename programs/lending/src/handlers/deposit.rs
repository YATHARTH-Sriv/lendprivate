use anchor_lang::prelude::*;
use arcium_anchor::prelude::*;
use arcium_client::idl::arcium::types::{CallbackAccount, CircuitSource, OffChainCircuitSource};
use anchor_spl::{
    token_interface::{self, TransferChecked},
};
use crate::{
    error::ErrorCode,
    constants::wsol_mint,
    DepositEncryptedCallback, 
    DepositEncryptedOutput, 
    DepositEvent, 
    DepositUsdcEncrypted, 
    InitDepositCompDef};

pub fn init_deposit_comp_def(ctx: Context<InitDepositCompDef>) -> Result<()> {
        init_comp_def(
            ctx.accounts,
            0,
            Some(CircuitSource::OffChain(OffChainCircuitSource {
                source: "https://indigo-deliberate-leech-195.mypinata.cloud/ipfs/bafybeie7rs44qi3ljqlcwnqvwvzfupwoy7ojkk5jsdh6vkfw32s77acps4".to_string(),
                hash: [0; 32],
            })),
            None,
        )?;
        Ok(())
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
        // Move funds into the protocol treasury before queueing the private computation.
        let transfer_accounts = TransferChecked {
            from: ctx.accounts.user_token_account.to_account_info(),
            mint: ctx.accounts.mint.to_account_info(),
            to: ctx.accounts.bank_token_account.to_account_info(),
            authority: ctx.accounts.signer.to_account_info(),
        };
        let cpi_program = ctx.accounts.token_program.to_account_info();
        let cpi_ctx = CpiContext::new(cpi_program, transfer_accounts);
        token_interface::transfer_checked(cpi_ctx, amount, ctx.accounts.mint.decimals)?;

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
            vec![DepositEncryptedCallback::callback_ix(&[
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

pub fn deposit_encrypted_callback(
        ctx: Context<DepositEncryptedCallback>,
        output: ComputationOutputs<DepositEncryptedOutput>,
    ) -> Result<()> {
        let encrypted = match output {
            ComputationOutputs::Success(DepositEncryptedOutput { field_0 }) => field_0,
            _ => return Err(ErrorCode::AbortedComputation.into()),
        };

        let bank = &mut ctx.accounts.bank;
        let user = &mut ctx.accounts.user_account;

        // Update bank totals (same regardless of asset)
        bank.total_deposits = encrypted.ciphertexts[0];
        bank.total_deposit_shares = encrypted.ciphertexts[1];

        // Check which asset this bank is for and update correct user fields
        if bank.mint_address == wsol_mint() {
            // SOL deposit
            user.deposited_sol = encrypted.ciphertexts[2];
            user.deposited_sol_shares = encrypted.ciphertexts[3];
        } else {
            // USDC deposit (or any other token)
            user.deposited_usdc = encrypted.ciphertexts[2];
            user.deposited_usdc_shares = encrypted.ciphertexts[3];
        }
        user.last_updated = Clock::get()?.unix_timestamp;

        emit!(DepositEvent {
            total_deposits: encrypted.ciphertexts[0],
            total_deposit_shares: encrypted.ciphertexts[1],
            user_deposited: encrypted.ciphertexts[2],
            user_deposit_shares: encrypted.ciphertexts[3],
            nonce: encrypted.nonce.to_le_bytes(),
        });

        Ok(())
}
