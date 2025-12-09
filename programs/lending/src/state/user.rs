use anchor_lang::prelude::*;

#[account]
#[derive(InitSpace)]
pub struct User {
    /// Pubkey of the user's wallet 
    pub owner: Pubkey,
    // /// User's deposited tokens in the SOL bank 
    // pub deposited_sol: u64,
    /// User's deposited tokens in the SOL bank ( Should Be Encrypted Right)
    pub deposited_sol: [u8;32],
    // /// User's deposited shares in the SOL bank 
    // pub deposited_sol_shares: u64,
    /// User's deposited shares in the SOL bank ( Should Be Encrypted Right)
    pub deposited_sol_shares: [u8;32],
    // /// User's borrowed tokens in the SOL bank 
    // pub borrowed_sol: u64,
    /// User's borrowed tokens in the SOL bank ( Should Be Encrypted Right)
    pub borrowed_sol: [u8;32],
    // /// User's borrowed shares in the SOL bank 
    // pub borrowed_sol_shares: u64, 
    /// User's borrowed shares in the SOL bank ( Should Be Encrypted Right)
    pub borrowed_sol_shares: [u8;32], 
    // /// User's deposited tokens in the USDC bank 
    // pub deposited_usdc: u64,
    /// User's deposited tokens in the USDC bank ( Should Be Encrypted Right)
    pub deposited_usdc: [u8;32],
    // /// User's deposited shares in the USDC bank 
    // pub deposited_usdc_shares: u64, 
    /// User's deposited shares in the USDC bank ( Should Be Encrypted Right)
    pub deposited_usdc_shares: [u8;32], 
    // /// User's borrowed tokens in the USDC bank 
    // pub borrowed_usdc: u64,
    /// User's borrowed tokens in the USDC bank ( Should Be Encrypted Right)
    pub borrowed_usdc: [u8;32],
    // /// User's borrowed shares in the USDC bank 
    // pub borrowed_usdc_shares: u64, 
     /// User's borrowed shares in the USDC bank ( Should Be Encrypted Right)
    pub borrowed_usdc_shares: [u8;32], 
    /// USDC mint address
    pub usdc_address: Pubkey,
    // /// Current health factor of the user 
    // pub health_factor: u64,
    /// Current health factor of the user ( Should Be Encrypted Right)
    pub health_factor: [u8;32],
    /// Last updated timestamp
    pub last_updated: i64,
}