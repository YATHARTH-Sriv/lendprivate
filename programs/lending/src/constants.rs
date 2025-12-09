use arcium_anchor::prelude::*;
use anchor_lang::prelude::Pubkey;
use std::str::FromStr;

pub const COMP_DEF_OFFSET_ADD_TOGETHER: u32 = comp_def_offset("add_together");
pub const COMP_DEF_OFFSET_DEPOSIT_ENCRYPTED: u32 = comp_def_offset("deposit_encrypted");
pub const COMP_DEF_OFFSET_WITHDRAW_ENCRYPTED: u32 = comp_def_offset("withdraw_encrypted");

// Wrapped SOL mint address (same on mainnet, devnet, and localnet)
// Using lazy_static or declaring in a function since const Pubkey::from_str isn't available
pub fn wsol_mint() -> Pubkey {
    Pubkey::from_str("So11111111111111111111111111111111111111112").unwrap()
}
pub const COMP_DEF_OFFSET_BORROW_ENCRYPTED: u32 = comp_def_offset("borrow_encrypted");
pub const COMP_DEF_OFFSET_REPAY_ENCRYPTED: u32 = comp_def_offset("repay_encrypted");
pub const COMP_DEF_OFFSET_LIQUIDATE_ENCRYPTED: u32 = comp_def_offset("liquidate_encrypted");
pub const COMP_DEF_OFFSET_ACCRUE_INTEREST_ENCRYPTED: u32 = comp_def_offset("accrue_interest_encrypted");

// Pyth price feed IDs (Solana mainnet/devnet)
pub const SOL_USD_FEED_ID: &str = "0xef0d8b6fda2ceba41da15d4095d1da392a0d2f8ed0c6c7bc0f4cfac8c280b56d";
pub const USDC_USD_FEED_ID: &str = "0xeaa020c61cc479712813461ce153894a96a6c00b21ed0cfc2798d1f9a9e9c94a";
pub const MAXIMUM_AGE: u64 = 100; // Allow price feed 100 sec old