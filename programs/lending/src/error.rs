use anchor_lang::prelude::*;

#[error_code]
pub enum ErrorCode {
    #[msg("The computation was aborted")]
    AbortedComputation,
    #[msg("Cluster not set")]
    ClusterNotSet,
    #[msg("User is not undercollateralized - cannot liquidate")]
    NotUndercollateralized,
    #[msg("Liquidation not allowed")]
    LiquidationNotAllowed,
    #[msg("Borrow exceeds maximum LTV ratio")]
    LTVExceeded,
}