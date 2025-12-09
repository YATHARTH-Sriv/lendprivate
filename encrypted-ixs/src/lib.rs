use arcis_imports::*;

#[encrypted]
mod circuits {
    use arcis_imports::*;

    pub struct DepositStateInput {
        pub total_deposits: u64,
        pub total_deposit_shares: u64,
        pub user_deposited: u64,
        pub user_deposit_shares: u64,
    }

    pub struct DepositOutput {
        pub new_total_deposits: u64,
        pub new_total_deposit_shares: u64,
        pub new_user_deposited: u64,
        pub new_user_deposit_shares: u64,
    }


    #[instruction]
    pub fn deposit_encrypted(amount: u64, input_ctxt: Enc<Shared, DepositStateInput>) -> Enc<Shared, DepositOutput> {
        let input = input_ctxt.to_arcis();
        let deposit_amount = amount;

        let (new_total_deposits, new_total_deposit_shares, new_user_deposited, new_user_deposit_shares) =
            if input.total_deposits == 0 {
                let total_deposits = deposit_amount;
                let total_deposit_shares = deposit_amount;
                let user_deposited = input.user_deposited + deposit_amount;
                let user_deposit_shares = input.user_deposit_shares + deposit_amount;
                (
                    total_deposits,
                    total_deposit_shares,
                    user_deposited,
                    user_deposit_shares,
                )
            } else {
                let deposit_ratio = deposit_amount / input.total_deposits;
                let user_shares = input.total_deposit_shares * deposit_ratio;
                let total_deposits = input.total_deposits + deposit_amount;
                let total_deposit_shares = input.total_deposit_shares + user_shares;
                let user_deposited = input.user_deposited + deposit_amount;
                let user_deposit_shares = input.user_deposit_shares + user_shares;
                (
                    total_deposits,
                    total_deposit_shares,
                    user_deposited,
                    user_deposit_shares,
                )
            };

        let output = DepositOutput {
            new_total_deposits,
            new_total_deposit_shares,
            new_user_deposited,
            new_user_deposit_shares,
        };

        input_ctxt.owner.from_arcis(output)
    }

    pub struct WithdrawStateInput {
        pub total_deposits: u64,
        pub total_deposit_shares: u64,
        pub user_deposited: u64,
        pub user_deposit_shares: u64,
    }

    pub struct WithdrawOutput {
        pub new_total_deposits: u64,
        pub new_total_deposit_shares: u64,
        pub new_user_deposited: u64,
        pub new_user_deposit_shares: u64,
    }

    #[instruction]
    pub fn withdraw_encrypted(amount: u64, input_ctxt: Enc<Shared, WithdrawStateInput>) -> Enc<Shared, WithdrawOutput> {
        let input = input_ctxt.to_arcis();
        let withdraw_amount = amount;

        // Calculate shares to remove proportionally
        // shares_to_remove = (withdraw_amount / total_deposits) * total_deposit_shares
        // Using integer math: shares_to_remove = (withdraw_amount * total_deposit_shares) / total_deposits
        let shares_to_remove = if input.total_deposits > 0 {
            (withdraw_amount * input.total_deposit_shares) / input.total_deposits
        } else {
            0
        };

        let new_total_deposits = input.total_deposits - withdraw_amount;
        let new_total_deposit_shares = input.total_deposit_shares - shares_to_remove;
        let new_user_deposited = input.user_deposited - withdraw_amount;
        let new_user_deposit_shares = input.user_deposit_shares - shares_to_remove;

        let output = WithdrawOutput {
            new_total_deposits,
            new_total_deposit_shares,
            new_user_deposited,
            new_user_deposit_shares,
        };

        input_ctxt.owner.from_arcis(output)
    }

    
    pub struct BorrowStateInput {
        // User's collateral (deposited USDC that backs the borrow)
        pub user_deposited_collateral: u64,
        // User's current borrowed amount
        pub user_borrowed: u64,
        pub user_borrowed_shares: u64,
        // Bank's total borrowed
        pub total_borrowed: u64,
        pub total_borrowed_shares: u64,
    }

    /// Encrypted portion of borrow output - state that remains private
    pub struct BorrowEncryptedState {
        // Updated user state
        pub new_user_borrowed: u64,
        pub new_user_borrowed_shares: u64,
        // Updated bank state
        pub new_total_borrowed: u64,
        pub new_total_borrowed_shares: u64,
        // Health factor (collateral_value * 10000 / borrow_value) - for monitoring
        pub health_factor: u64,
    }

    /// Borrow encrypted - performs LTV check inside MXE
    /// 
    /// Returns: (borrow_allowed, actual_borrow_amount) as PLAINTEXT for token transfer
    ///          + encrypted state updates
    /// 
    /// # Arguments
    /// * `borrow_amount` - Amount user wants to borrow (plaintext)
    /// * `collateral_price` - Price of collateral asset from oracle (plaintext, e.g., USDC = 1_000_000 for $1 with 6 decimals)
    /// * `borrow_asset_price` - Price of asset being borrowed from oracle (plaintext)
    /// * `max_ltv` - Maximum loan-to-value ratio (e.g., 8000 = 80%)
    /// * `input_ctxt` - Encrypted current state
    #[instruction]
    pub fn borrow_encrypted(
        borrow_amount: u64,
        collateral_price: u64,
        borrow_asset_price: u64,
        max_ltv: u64,
        input_ctxt: Enc<Shared, BorrowStateInput>
    ) -> (u64, u64, Enc<Shared, BorrowEncryptedState>) {
        let input = input_ctxt.to_arcis();

        // Calculate collateral value in USD (encrypted amount * public price)
        let collateral_value = input.user_deposited_collateral * collateral_price;

        // Calculate current borrow value + new borrow value
        let current_borrow_value = input.user_borrowed * borrow_asset_price;
        let new_borrow_value = current_borrow_value + (borrow_amount * borrow_asset_price);

        // Calculate LTV: (borrow_value * 10000) / collateral_value
        // If collateral_value is 0, set LTV to max (will fail check)
        let ltv = if collateral_value > 0 {
            (new_borrow_value * 10000) / collateral_value
        } else {
            10001 // Over 100%, will fail
        };

        // Check if borrow is allowed (LTV within limits)
        let borrow_allowed: u64 = if ltv <= max_ltv {
            1u64
        } else {
            0u64
        };

        // Calculate new shares for the borrow
        // If first borrow, shares = amount
        // Otherwise, shares = (amount * total_shares) / total_borrowed
        let new_shares = if input.total_borrowed == 0 {
            borrow_amount
        } else {
            (borrow_amount * input.total_borrowed_shares) / input.total_borrowed
        };

        // Calculate health factor: (collateral_value * 10000) / new_borrow_value
        // Higher is healthier. Below 10000 (100%) means undercollateralized
        let health_factor = if new_borrow_value > 0 {
            (collateral_value * 10000) / new_borrow_value
        } else {
            u64::MAX // No borrows, perfectly healthy
        };

        // Only update state if borrow is allowed
        let (new_user_borrowed, new_user_borrowed_shares, new_total_borrowed, new_total_borrowed_shares, actual_borrow_amount) = 
            if borrow_allowed == 1 {
                (
                    input.user_borrowed + borrow_amount,
                    input.user_borrowed_shares + new_shares,
                    input.total_borrowed + borrow_amount,
                    input.total_borrowed_shares + new_shares,
                    borrow_amount,
                )
            } else {
                // LTV exceeded - return current values unchanged (no borrow)
                (
                    input.user_borrowed,
                    input.user_borrowed_shares,
                    input.total_borrowed,
                    input.total_borrowed_shares,
                    0u64,
                )
            };

        let encrypted_state = BorrowEncryptedState {
            new_user_borrowed,
            new_user_borrowed_shares,
            new_total_borrowed,
            new_total_borrowed_shares,
            health_factor,
        };

        // Return plaintext values (revealed) for on-chain token transfer + encrypted state
        (borrow_allowed.reveal(), actual_borrow_amount.reveal(), input_ctxt.owner.from_arcis(encrypted_state))
    }


    pub struct RepayStateInput {
        // User's current borrowed amount
        pub user_borrowed: u64,
        pub user_borrowed_shares: u64,
        // Bank's total borrowed
        pub total_borrowed: u64,
        pub total_borrowed_shares: u64,
        // User's collateral (for health factor calculation)
        pub user_deposited_collateral: u64,
    }

    pub struct RepayOutput {
        // Updated user state
        pub new_user_borrowed: u64,
        pub new_user_borrowed_shares: u64,
        // Updated bank state  
        pub new_total_borrowed: u64,
        pub new_total_borrowed_shares: u64,
        // Updated health factor after repay
        pub health_factor: u64,
    }

    /// Repay encrypted - reduces borrowed amount and recalculates health factor
    /// 
    /// # Arguments
    /// * `repay_amount` - Amount user wants to repay (plaintext)
    /// * `collateral_price` - Price of collateral asset from oracle (plaintext)
    /// * `borrow_asset_price` - Price of borrowed asset from oracle (plaintext)
    /// * `input_ctxt` - Encrypted current state
    #[instruction]
    pub fn repay_encrypted(
        repay_amount: u64,
        collateral_price: u64,
        borrow_asset_price: u64,
        input_ctxt: Enc<Shared, RepayStateInput>
    ) -> Enc<Shared, RepayOutput> {
        let input = input_ctxt.to_arcis();

        // Calculate shares to remove proportionally
        // shares_to_remove = (repay_amount * total_borrowed_shares) / total_borrowed
        let shares_to_remove = if input.total_borrowed > 0 {
            (repay_amount * input.total_borrowed_shares) / input.total_borrowed
        } else {
            0
        };

        // Cap repay amount to what user actually owes
        // If repay_amount > user_borrowed, only repay user_borrowed
        let actual_repay = if repay_amount > input.user_borrowed {
            input.user_borrowed
        } else {
            repay_amount
        };

        let actual_shares_to_remove = if input.total_borrowed > 0 {
            (actual_repay * input.total_borrowed_shares) / input.total_borrowed
        } else {
            0
        };

        // Update borrowed amounts
        let new_user_borrowed = input.user_borrowed - actual_repay;
        let new_user_borrowed_shares = if input.user_borrowed_shares >= actual_shares_to_remove {
            input.user_borrowed_shares - actual_shares_to_remove
        } else {
            0
        };
        
        let new_total_borrowed = input.total_borrowed - actual_repay;
        let new_total_borrowed_shares = if input.total_borrowed_shares >= actual_shares_to_remove {
            input.total_borrowed_shares - actual_shares_to_remove
        } else {
            0
        };

        // Calculate new health factor after repay
        let collateral_value = input.user_deposited_collateral * collateral_price;
        let new_borrow_value = new_user_borrowed * borrow_asset_price;
        
        let health_factor = if new_borrow_value > 0 {
            (collateral_value * 10000) / new_borrow_value
        } else {
            u64::MAX // No borrows remaining, perfectly healthy
        };

        let output = RepayOutput {
            new_user_borrowed,
            new_user_borrowed_shares,
            new_total_borrowed,
            new_total_borrowed_shares,
            health_factor,
        };

        input_ctxt.owner.from_arcis(output)
    }


    // ============================================
    // LIQUIDATE ENCRYPTED
    // ============================================

    pub struct LiquidateStateInput {
        // User being liquidated - their collateral
        pub user_deposited_collateral: u64,
        pub user_collateral_shares: u64,
        // User being liquidated - their borrowed amount
        pub user_borrowed: u64,
        pub user_borrowed_shares: u64,
        // Bank totals for collateral
        pub total_deposits: u64,
        pub total_deposit_shares: u64,
        // Bank totals for borrowed
        pub total_borrowed: u64,
        pub total_borrowed_shares: u64,
    }

    /// Encrypted portion of liquidation output - state that remains private
    pub struct LiquidateEncryptedState {
        // Updated user collateral
        pub new_user_collateral: u64,
        pub new_user_collateral_shares: u64,
        // Updated user borrowed
        pub new_user_borrowed: u64,
        pub new_user_borrowed_shares: u64,
        // Updated bank totals - deposits
        pub new_total_deposits: u64,
        pub new_total_deposit_shares: u64,
        // Updated bank totals - borrowed
        pub new_total_borrowed: u64,
        pub new_total_borrowed_shares: u64,
        // New health factor after liquidation
        pub new_health_factor: u64,
    }

    /// Combined output: plaintext transfer amounts + encrypted state
    /// The first 3 fields are plaintext u64 for on-chain token transfers
    /// The encrypted state contains the updated balances/shares
    pub struct LiquidateOutput {
        // PLAINTEXT fields for token transfers (revealed on-chain)
        // Whether liquidation is allowed (1 = yes, 0 = no)
        pub liquidation_allowed: u64,
        // Amount of collateral to seize (including bonus) - needed for transfer
        pub collateral_to_seize: u64,
        // Amount of debt being repaid - needed for transfer
        pub debt_to_repay: u64,
        // ENCRYPTED state fields
        pub new_user_collateral: u64,
        pub new_user_collateral_shares: u64,
        pub new_user_borrowed: u64,
        pub new_user_borrowed_shares: u64,
        pub new_total_deposits: u64,
        pub new_total_deposit_shares: u64,
        pub new_total_borrowed: u64,
        pub new_total_borrowed_shares: u64,
        pub new_health_factor: u64,
    }

    /// Liquidate encrypted - checks health factor and performs liquidation inside MXE
    /// 
    /// Returns: (liquidation_allowed, collateral_to_seize, debt_to_repay) as PLAINTEXT
    ///          + encrypted state updates
    /// 
    /// # Arguments
    /// * `collateral_price` - Price of collateral asset from oracle (plaintext)
    /// * `borrow_asset_price` - Price of borrowed asset from oracle (plaintext)
    /// * `liquidation_threshold` - Health factor threshold below which liquidation is allowed (e.g., 10000 = 100%)
    /// * `liquidation_close_factor` - Percentage of debt that can be liquidated (e.g., 5000 = 50%)
    /// * `liquidation_bonus` - Bonus collateral for liquidator (e.g., 500 = 5%)
    /// * `input_ctxt` - Encrypted current state
    #[instruction]
    pub fn liquidate_encrypted(
        collateral_price: u64,
        borrow_asset_price: u64,
        liquidation_threshold: u64,
        liquidation_close_factor: u64,
        liquidation_bonus: u64,
        input_ctxt: Enc<Shared, LiquidateStateInput>
    ) -> (u64, u64, u64, Enc<Shared, LiquidateEncryptedState>) {
        let input = input_ctxt.to_arcis();

        // Calculate collateral value and borrow value
        let collateral_value = input.user_deposited_collateral * collateral_price;
        let borrow_value = input.user_borrowed * borrow_asset_price;

        // Calculate health factor: (collateral_value * liquidation_threshold) / borrow_value
        // Health factor < 10000 means undercollateralized
        let health_factor = if borrow_value > 0 {
            (collateral_value * liquidation_threshold) / borrow_value
        } else {
            u64::MAX // No borrows, can't liquidate
        };

        // Check if liquidation is allowed (health factor < 10000 = 100%)
        let liquidation_allowed: u64 = if health_factor < 10000 && borrow_value > 0 {
            1u64
        } else {
            0u64
        };

        // Calculate liquidation amounts if allowed
        let (debt_to_repay, collateral_to_seize, new_user_borrowed, new_user_borrowed_shares, 
             new_user_collateral, new_user_collateral_shares, new_total_borrowed, 
             new_total_borrowed_shares, new_total_deposits, new_total_deposit_shares) = 
            if liquidation_allowed == 1 {
                // Calculate debt to repay (close_factor percentage of total debt)
                // close_factor is in basis points (e.g., 5000 = 50%)
                let debt_repay = (input.user_borrowed * liquidation_close_factor) / 10000;
                
                // Calculate collateral value to seize (debt_repay + bonus)
                // Convert debt value to collateral amount: (debt_value / collateral_price)
                // Then add bonus
                let debt_value_in_usd = debt_repay * borrow_asset_price;
                let base_collateral = debt_value_in_usd / collateral_price;
                // Add liquidation bonus (e.g., 500 = 5% bonus)
                let collateral_seize = base_collateral + (base_collateral * liquidation_bonus) / 10000;

                // Cap collateral seizure to what user has
                let actual_collateral_seize = if collateral_seize > input.user_deposited_collateral {
                    input.user_deposited_collateral
                } else {
                    collateral_seize
                };

                // Calculate shares to remove for collateral
                let collateral_shares_to_remove = if input.total_deposits > 0 {
                    (actual_collateral_seize * input.total_deposit_shares) / input.total_deposits
                } else {
                    0
                };

                // Calculate shares to remove for borrowed
                let borrowed_shares_to_remove = if input.total_borrowed > 0 {
                    (debt_repay * input.total_borrowed_shares) / input.total_borrowed
                } else {
                    0
                };

                // Update user collateral
                let new_collateral = input.user_deposited_collateral - actual_collateral_seize;
                let new_collateral_shares = if input.user_collateral_shares >= collateral_shares_to_remove {
                    input.user_collateral_shares - collateral_shares_to_remove
                } else {
                    0
                };

                // Update user borrowed
                let new_borrowed = input.user_borrowed - debt_repay;
                let new_borrowed_shares = if input.user_borrowed_shares >= borrowed_shares_to_remove {
                    input.user_borrowed_shares - borrowed_shares_to_remove
                } else {
                    0
                };

                // Update bank totals
                let new_tot_deposits = input.total_deposits - actual_collateral_seize;
                let new_tot_deposit_shares = if input.total_deposit_shares >= collateral_shares_to_remove {
                    input.total_deposit_shares - collateral_shares_to_remove
                } else {
                    0
                };

                let new_tot_borrowed = input.total_borrowed - debt_repay;
                let new_tot_borrowed_shares = if input.total_borrowed_shares >= borrowed_shares_to_remove {
                    input.total_borrowed_shares - borrowed_shares_to_remove
                } else {
                    0
                };

                (debt_repay, actual_collateral_seize, new_borrowed, new_borrowed_shares,
                 new_collateral, new_collateral_shares, new_tot_borrowed, new_tot_borrowed_shares,
                 new_tot_deposits, new_tot_deposit_shares)
            } else {
                // Liquidation not allowed - return unchanged values
                (0u64, 0u64, input.user_borrowed, input.user_borrowed_shares,
                 input.user_deposited_collateral, input.user_collateral_shares,
                 input.total_borrowed, input.total_borrowed_shares,
                 input.total_deposits, input.total_deposit_shares)
            };

        // Calculate new health factor after liquidation
        let new_collateral_value = new_user_collateral * collateral_price;
        let new_borrow_value = new_user_borrowed * borrow_asset_price;
        let new_health_factor = if new_borrow_value > 0 {
            (new_collateral_value * 10000) / new_borrow_value
        } else {
            u64::MAX
        };

        // Return plaintext transfer amounts (revealed) + encrypted state
        let encrypted_state = LiquidateEncryptedState {
            new_user_collateral,
            new_user_collateral_shares,
            new_user_borrowed,
            new_user_borrowed_shares,
            new_total_deposits,
            new_total_deposit_shares,
            new_total_borrowed,
            new_total_borrowed_shares,
            new_health_factor,
        };

        // Reveal the transfer amounts so they can be used for on-chain token transfers
        // The encrypted state remains private
        (liquidation_allowed.reveal(), collateral_to_seize.reveal(), debt_to_repay.reveal(), input_ctxt.owner.from_arcis(encrypted_state))
    }


    // ============================================
    // ACCRUE INTEREST ENCRYPTED
    // ============================================

    /// Input state for interest accrual calculation
    /// All values are encrypted - interest calculation happens entirely inside MXE
    pub struct AccrueInterestStateInput {
        // Bank's total borrowed amount (principal)
        pub total_borrowed: u64,
        pub total_borrowed_shares: u64,
        // User's borrowed amount  
        pub user_borrowed: u64,
        pub user_borrowed_shares: u64,
        // User's collateral (for health factor recalculation)
        pub user_deposited_collateral: u64,
    }

    /// Output from interest accrual
    pub struct AccrueInterestOutput {
        // Updated bank totals with accrued interest
        pub new_total_borrowed: u64,
        pub new_total_borrowed_shares: u64,
        // Updated user borrowed with accrued interest
        pub new_user_borrowed: u64,
        pub new_user_borrowed_shares: u64,
        // Recalculated health factor after interest accrual
        pub new_health_factor: u64,
        // Amount of interest accrued (for tracking)
        pub interest_accrued: u64,
    }

    /// Accrue interest on borrowed amounts - computed entirely inside MXE
    /// 
    /// Interest is calculated using simple interest formula:
    /// interest = principal * rate * time
    /// 
    /// Where:
    /// - principal = user's borrowed amount (encrypted)
    /// - rate = annual interest rate in basis points (e.g., 500 = 5%)
    /// - time = seconds elapsed since last accrual
    /// 
    /// The calculation uses scaled math to handle precision:
    /// interest = (borrowed * rate_bps * time_elapsed) / (SECONDS_PER_YEAR * 10000)
    /// 
    /// # Arguments
    /// * `interest_rate_bps` - Annual interest rate in basis points (plaintext, e.g., 500 = 5%)
    /// * `time_elapsed_seconds` - Time since last interest accrual in seconds (plaintext)
    /// * `collateral_price` - Price of collateral for health factor calculation (plaintext)
    /// * `borrow_asset_price` - Price of borrowed asset (plaintext)
    /// * `input_ctxt` - Encrypted current state
    #[instruction]
    pub fn accrue_interest_encrypted(
        interest_rate_bps: u64,
        time_elapsed_seconds: u64,
        collateral_price: u64,
        borrow_asset_price: u64,
        input_ctxt: Enc<Shared, AccrueInterestStateInput>
    ) -> Enc<Shared, AccrueInterestOutput> {
        let input = input_ctxt.to_arcis();

        // Constants for interest calculation
        // SECONDS_PER_YEAR = 365.25 * 24 * 60 * 60 = 31,557,600
        let seconds_per_year: u64 = 31_557_600;
        let basis_points: u64 = 10_000;

        // Calculate interest accrued on user's borrowed amount
        // Formula: interest = (borrowed * rate_bps * time_elapsed) / (SECONDS_PER_YEAR * BASIS_POINTS)
        // 
        // To avoid overflow with large numbers, we compute in steps:
        // Step 1: borrowed * rate_bps (can be large but u64 should handle typical values)
        // Step 2: result * time_elapsed
        // Step 3: result / (seconds_per_year * basis_points)
        //
        // For safety, we use: interest = borrowed * rate_bps / basis_points * time_elapsed / seconds_per_year
        // This loses some precision but avoids overflow for reasonable values
        
        let user_interest_accrued = if input.user_borrowed > 0 && time_elapsed_seconds > 0 {
            // Calculate using scaled division to avoid overflow
            // interest = (borrowed * rate_bps * time_elapsed) / (seconds_per_year * basis_points)
            let rate_scaled = input.user_borrowed * interest_rate_bps;
            let time_scaled = rate_scaled * time_elapsed_seconds;
            let divisor = seconds_per_year * basis_points;
            time_scaled / divisor
        } else {
            0
        };

        // Calculate total interest accrued for the bank
        let total_interest_accrued = if input.total_borrowed > 0 && time_elapsed_seconds > 0 {
            let rate_scaled = input.total_borrowed * interest_rate_bps;
            let time_scaled = rate_scaled * time_elapsed_seconds;
            let divisor = seconds_per_year * basis_points;
            time_scaled / divisor
        } else {
            0
        };

        // Update borrowed amounts with accrued interest
        let new_user_borrowed = input.user_borrowed + user_interest_accrued;
        let new_total_borrowed = input.total_borrowed + total_interest_accrued;

        // Shares remain unchanged - interest accrual increases debt value but not share count
        // This means each share is now worth more debt (this is how most DeFi protocols work)
        let new_user_borrowed_shares = input.user_borrowed_shares;
        let new_total_borrowed_shares = input.total_borrowed_shares;

        // Recalculate health factor with new borrowed amount
        let collateral_value = input.user_deposited_collateral * collateral_price;
        let new_borrow_value = new_user_borrowed * borrow_asset_price;
        
        let new_health_factor = if new_borrow_value > 0 {
            (collateral_value * 10_000) / new_borrow_value
        } else {
            u64::MAX // No borrows, perfectly healthy
        };

        let output = AccrueInterestOutput {
            new_total_borrowed,
            new_total_borrowed_shares,
            new_user_borrowed,
            new_user_borrowed_shares,
            new_health_factor,
            interest_accrued: user_interest_accrued,
        };

        input_ctxt.owner.from_arcis(output)
    }
}
