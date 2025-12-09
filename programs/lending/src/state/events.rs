use anchor_lang::prelude::*;


#[event]
pub struct SumEvent {
    pub sum: [u8; 32],
    pub nonce: [u8; 16],
}

#[event]
pub struct DepositEvent {
    pub total_deposits: [u8; 32],
    pub total_deposit_shares: [u8; 32],
    pub user_deposited: [u8; 32],
    pub user_deposit_shares: [u8; 32],
    pub nonce: [u8; 16],
}

#[event]
pub struct WithdrawEvent {
    pub total_deposits: [u8; 32],
    pub total_deposit_shares: [u8; 32],
    pub user_deposited: [u8; 32],
    pub user_deposit_shares: [u8; 32],
    pub nonce: [u8; 16],
}

#[event]
pub struct BorrowEvent {
    // Plaintext outputs (revealed from MXE)
    pub borrow_allowed: u64,
    pub actual_borrow_amount: u64,
    // Encrypted outputs
    pub user_borrowed: [u8; 32],
    pub user_borrowed_shares: [u8; 32],
    pub total_borrowed: [u8; 32],
    pub total_borrowed_shares: [u8; 32],
    pub health_factor: [u8; 32],
    pub nonce: [u8; 16],
}

#[event]
pub struct RepayEvent {
    pub user_borrowed: [u8; 32],
    pub user_borrowed_shares: [u8; 32],
    pub total_borrowed: [u8; 32],
    pub total_borrowed_shares: [u8; 32],
    pub health_factor: [u8; 32],
    pub nonce: [u8; 16],
}

#[event]
pub struct LiquidateEvent {
    // Plaintext outputs (revealed from MXE)
    pub liquidation_allowed: u64,
    pub collateral_seized: u64,
    pub debt_repaid: u64,
    // Encrypted outputs
    pub user_collateral: [u8; 32],
    pub user_collateral_shares: [u8; 32],
    pub user_borrowed: [u8; 32],
    pub user_borrowed_shares: [u8; 32],
    pub total_deposits: [u8; 32],
    pub total_deposit_shares: [u8; 32],
    pub total_borrowed: [u8; 32],
    pub total_borrowed_shares: [u8; 32],
    pub health_factor: [u8; 32],
    pub nonce: [u8; 16],
}

#[event]
pub struct AccrueInterestEvent {
    pub total_borrowed: [u8; 32],
    pub total_borrowed_shares: [u8; 32],
    pub user_borrowed: [u8; 32],
    pub user_borrowed_shares: [u8; 32],
    pub health_factor: [u8; 32],
    pub interest_accrued: [u8; 32],
    pub nonce: [u8; 16],
}
