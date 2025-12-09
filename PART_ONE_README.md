# Private Lending Protocol - Part One: Deposits & Withdrawals

## Overview

This is a **privacy-preserving lending protocol** built on Solana using [Arcium](https://arcium.com/) for encrypted computations. Unlike traditional DeFi lending protocols where all collateral amounts, deposits, and positions are publicly visible on-chain, this protocol keeps user balances and positions **fully encrypted** while still allowing the protocol to function correctly.

## What We've Built So Far

### Core Features Implemented

1. **Bank Initialization** - Create lending pools for tokens
2. **User Account Initialization** - Register users with encrypted balance fields
3. **Encrypted Deposits** - Deposit tokens with privacy-preserving share calculations
4. **Encrypted Withdrawals** - Withdraw tokens while keeping balances private

---

## Architecture

### On-Chain Components

```
┌─────────────────────────────────────────────────────────────────┐
│                     Solana Program (Anchor)                      │
├─────────────────────────────────────────────────────────────────┤
│  - Bank Account (per token)                                      │
│    • total_deposits: [u8; 32]      ← Encrypted                  │
│    • total_deposit_shares: [u8; 32] ← Encrypted                 │
│    • liquidation_threshold, max_ltv, etc.                       │
│                                                                  │
│  - User Account (per user)                                       │
│    • deposited_usdc: [u8; 32]       ← Encrypted                 │
│    • deposited_usdc_shares: [u8; 32] ← Encrypted                │
│    • health_factor: [u8; 32]        ← Encrypted                 │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│                   Arcium MXE (Multi-Party Execution)             │
├─────────────────────────────────────────────────────────────────┤
│  - Executes encrypted computations off-chain                     │
│  - Multiple nodes compute on secret-shared data                  │
│  - Results are encrypted and returned via callbacks              │
└─────────────────────────────────────────────────────────────────┘
```

### Encrypted Circuits (MPC Programs)

Located in `encrypted-ixs/src/lib.rs`:

```rust
// Deposit: Calculate new shares when depositing
pub fn deposit_encrypted(...) -> Enc<Shared, DepositOutput>

// Withdraw: Calculate shares to remove when withdrawing  
pub fn withdraw_encrypted(...) -> Enc<Shared, WithdrawOutput>
```

---

## Share-Based Accounting System

### Why Shares?

We use a **share-based system** (similar to Compound's cTokens or Aave's aTokens) to track user deposits. This allows:

1. **Interest accrual** without updating every user's balance
2. **Fair distribution** of interest among depositors
3. **Efficient withdrawals** based on proportional ownership

### The Math

#### On Deposit:
```
If pool is empty (first deposit):
    shares_to_mint = deposit_amount
    
If pool has existing deposits:
    shares_to_mint = (deposit_amount * total_shares) / total_deposits
```

#### On Withdrawal:
```
shares_to_burn = (withdraw_amount * total_shares) / total_deposits
```

### Example Scenario

```
Initial State:
  total_deposits = 0
  total_shares = 0

User A deposits 1,000 USDC:
  shares_minted = 1,000 (first deposit, 1:1 ratio)
  → total_deposits = 1,000
  → total_shares = 1,000
  → User A shares = 1,000

Interest accrues, pool grows to 1,100 USDC:
  → total_deposits = 1,100
  → total_shares = 1,000 (unchanged)
  → Each share now worth 1.1 USDC

User A withdraws 550 USDC:
  shares_to_burn = (550 * 1,000) / 1,100 = 500
  → total_deposits = 550
  → total_shares = 500
  → User A shares = 500
```

### Privacy Preservation

The key insight is that **all these calculations happen inside Arcium's encrypted execution environment**. The on-chain state only stores encrypted ciphertexts:

```rust
// What's stored on-chain (encrypted, unreadable)
pub struct Bank {
    pub total_deposits: [u8; 32],        // Encrypted u64
    pub total_deposit_shares: [u8; 32],  // Encrypted u64
}

pub struct User {
    pub deposited_usdc: [u8; 32],        // Encrypted u64
    pub deposited_usdc_shares: [u8; 32], // Encrypted u64
}
```

---

## Detailed Flow: Encrypted Deposit

### Step 1: Client Encrypts Input State
```typescript
// Client-side encryption
const cipher = new RescueCipher(sharedSecret);
const statePlaintext = [0n, 0n, 0n, 0n]; // Initial state
const stateCiphertext = cipher.encrypt(statePlaintext, nonce);
```

### Step 2: Token Transfer + Queue Computation
```rust
// 1. Transfer tokens from user to bank treasury
token_interface::transfer_checked(cpi_ctx, amount, decimals)?;

// 2. Queue encrypted computation
queue_computation(ctx.accounts, computation_offset, args, ...)?;
```

### Step 3: MXE Executes Circuit
```rust
// Inside Arcium's secure MPC environment
pub fn deposit_encrypted(
    amount: u64,                           // Plaintext deposit amount
    input_ctxt: Enc<Shared, DepositStateInput>  // Encrypted current state
) -> Enc<Shared, DepositOutput> {
    
    let state = input_ctxt.decrypt();
    
    // Calculate new shares
    let new_shares = if state.total_deposit_shares == 0 {
        amount
    } else {
        (amount * state.total_deposit_shares) / state.total_deposits
    };
    
    // Update state
    let new_total_deposits = state.total_deposits + amount;
    let new_total_shares = state.total_deposit_shares + new_shares;
    let new_user_deposited = state.user_deposited + amount;
    let new_user_shares = state.user_deposit_shares + new_shares;
    
    // Return encrypted result
    DepositOutput { ... }.encrypt()
}
```

### Step 4: Callback Updates On-Chain State
```rust
#[arcium_callback(encrypted_ix = "deposit_encrypted")]
pub fn deposit_encrypted_callback(ctx, output) -> Result<()> {
    // Update bank with encrypted values
    bank.total_deposits = encrypted.ciphertexts[0];
    bank.total_deposit_shares = encrypted.ciphertexts[1];
    
    // Update user with encrypted values
    user.deposited_usdc = encrypted.ciphertexts[2];
    user.deposited_usdc_shares = encrypted.ciphertexts[3];
    
    emit!(DepositEvent { ... });
}
```

---

## Detailed Flow: Encrypted Withdrawal

### Key Difference from Deposit

For withdrawals, the **token transfer happens in the main instruction** (not the callback) because:
1. We need to transfer tokens immediately to the user
2. The callback only updates the encrypted state
3. The bank PDA signs the transfer using seeds

### Step 1: Queue Computation + Transfer Tokens
```rust
pub fn withdraw_usdc_encrypted(ctx, amount, ...) -> Result<()> {
    // Queue the encrypted computation first
    queue_computation(ctx.accounts, ...)?;
    
    // Transfer tokens from bank to user (PDA-signed)
    let signer_seeds = &[b"treasury", mint_key.as_ref(), &[bump]];
    token_interface::transfer_checked(cpi_ctx_with_signer, amount, decimals)?;
}
```

### Step 2: MXE Calculates New Shares
```rust
pub fn withdraw_encrypted(
    amount: u64,
    input_ctxt: Enc<Shared, WithdrawStateInput>
) -> Enc<Shared, WithdrawOutput> {
    
    let state = input_ctxt.decrypt();
    
    // Calculate shares to remove
    let shares_to_remove = (amount * state.total_deposit_shares) / state.total_deposits;
    
    // Update state (subtract)
    let new_total_deposits = state.total_deposits - amount;
    let new_total_shares = state.total_deposit_shares - shares_to_remove;
    let new_user_deposited = state.user_deposited - amount;
    let new_user_shares = state.user_deposit_shares - shares_to_remove;
    
    WithdrawOutput { ... }.encrypt()
}
```

### Step 3: Callback Updates Encrypted State
```rust
#[arcium_callback(encrypted_ix = "withdraw_encrypted")]
pub fn withdraw_encrypted_callback(ctx, output) -> Result<()> {
    bank.total_deposits = encrypted.ciphertexts[0];
    bank.total_deposit_shares = encrypted.ciphertexts[1];
    user.deposited_usdc = encrypted.ciphertexts[2];
    user.deposited_usdc_shares = encrypted.ciphertexts[3];
    
    emit!(WithdrawEvent { ... });
}
```

---

## Account Structures

### Bank Account
```rust
#[account]
pub struct Bank {
    pub authority: Pubkey,              // Admin
    pub mint_address: Pubkey,           // Token mint
    pub total_deposits: [u8; 32],       // 🔒 Encrypted
    pub total_deposit_shares: [u8; 32], // 🔒 Encrypted
    pub total_borrowed: [u8; 32],       // 🔒 Encrypted (for Part 2)
    pub total_borrowed_shares: [u8; 32],// 🔒 Encrypted (for Part 2)
    pub liquidation_threshold: u64,     // Public (e.g., 90%)
    pub max_ltv: u64,                   // Public (e.g., 80%)
    pub interest_rate: u64,             // Public
    pub last_updated: i64,              // Timestamp
}
```

### User Account
```rust
#[account]
pub struct User {
    pub owner: Pubkey,
    pub deposited_usdc: [u8; 32],        // 🔒 Encrypted
    pub deposited_usdc_shares: [u8; 32], // 🔒 Encrypted
    pub borrowed_usdc: [u8; 32],         // 🔒 Encrypted (for Part 2)
    pub borrowed_usdc_shares: [u8; 32],  // 🔒 Encrypted (for Part 2)
    pub health_factor: [u8; 32],         // 🔒 Encrypted (for Part 2)
    pub usdc_address: Pubkey,
    pub last_updated: i64,
}
```

---

## Test Results

All tests passing:

```
  Lending
    ✔ initializes add_together computation definition and executes secure sum
    ✔ initializes bank and user accounts
    ✔ processes an encrypted USDC deposit (2500ms)
    ✔ processes an encrypted USDC withdrawal (2869ms)

  4 passing (10s)
```

### Test Scenario Executed:
1. **Deposit 1,000,000 tokens** → Bank and user both show 1,000,000 (encrypted)
2. **Withdraw 500,000 tokens** → Bank has 500,000, user received 500,000 back

---

## File Structure

```
lending/
├── programs/lending/src/lib.rs     # Main Anchor program
├── encrypted-ixs/src/lib.rs        # Arcium encrypted circuits
├── tests/lending.ts                # Integration tests
├── target/idl/lending.json         # Generated IDL
└── build/
    ├── deposit_encrypted.arcis     # Compiled deposit circuit
    └── withdraw_encrypted.arcis    # Compiled withdraw circuit
```

---

## Security Considerations

### What's Private
- ✅ User deposit amounts
- ✅ User share balances
- ✅ Total pool deposits
- ✅ Total pool shares

### What's Public
- ❌ Transaction events (deposit/withdraw occurred)
- ❌ Token transfer amounts (visible in SPL token transfers)
- ❌ Protocol parameters (LTV, liquidation threshold)

### Trust Assumptions
- Arcium MXE nodes are honest-majority (threshold MPC)
- Client correctly encrypts input state
- No front-running of encrypted computations

---

## Next Steps (Part Two)

1. **Borrowing** - `borrow_encrypted` circuit
2. **Repayment** - `repay_encrypted` circuit  
3. **Health Factor Calculation** - Private LTV monitoring
4. **Liquidation** - `liquidate_encrypted` with private health checks
5. **Interest Accrual** - Time-based interest updates

---

## Running the Project

```bash
# Install dependencies
yarn install

# Build circuits and program
arcium build

# Run tests
arcium test
```

---

## References

- [Arcium Documentation](https://docs.arcium.com/)
- [Anchor Framework](https://www.anchor-lang.com/)
- [Compound cToken Model](https://compound.finance/docs/ctokens)
