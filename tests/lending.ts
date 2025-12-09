import * as anchor from "@coral-xyz/anchor";
import { Program } from "@coral-xyz/anchor";
import { PublicKey, SystemProgram, LAMPORTS_PER_SOL, Connection, Keypair } from "@solana/web3.js";
import { Lending } from "../target/types/lending";
import { randomBytes } from "crypto";
import {
  ASSOCIATED_TOKEN_PROGRAM_ID,
  TOKEN_PROGRAM_ID,
  NATIVE_MINT,
  createMint,
  getAccount,
  getOrCreateAssociatedTokenAccount,
  mintTo,
  createAssociatedTokenAccountInstruction,
  getAssociatedTokenAddress,
  createSyncNativeInstruction,
} from "@solana/spl-token";
import {
  awaitComputationFinalization,
  getArciumEnv,
  getCompDefAccOffset,
  getArciumAccountBaseSeed,
  getArciumProgAddress,
  uploadCircuit,
  buildFinalizeCompDefTx,
  RescueCipher,
  deserializeLE,
  getMXEPublicKey,
  getMXEAccAddress,
  getMempoolAccAddress,
  getCompDefAccAddress,
  getExecutingPoolAccAddress,
  getComputationAccAddress,
  getClusterAccAddress,
  x25519,
} from "@arcium-hq/client";
import * as fs from "fs";
import * as os from "os";
import { expect } from "chai";

// Helper function to read keypair - moved here so it can be used in provider setup
function readKpJson(path: string): anchor.web3.Keypair {
  const file = fs.readFileSync(path);
  return anchor.web3.Keypair.fromSecretKey(
    new Uint8Array(JSON.parse(file.toString())),
  );
}

// Cluster configuration
// For localnet testing: null (uses ARCIUM_CLUSTER_PUBKEY from env)
// For devnet/testnet: specific cluster offset
const CLUSTER_OFFSET: number | null = 768109697; // Arcium v0.4.0 devnet cluster

/**
 * Gets the cluster account address based on configuration.
 * - If CLUSTER_OFFSET is set: Uses getClusterAccAddress (devnet/testnet)
 * - If null: Uses getArciumEnv().arciumClusterPubkey (localnet)
 */
function getClusterAccount(): PublicKey {
  if (CLUSTER_OFFSET !== null) {
    return getClusterAccAddress(CLUSTER_OFFSET);
  } else {
    return getArciumEnv().arciumClusterPubkey;
  }
}

describe("Lending Protocol - Phase 1: Deposit & Withdraw", () => {
  // Setup for devnet - create provider manually
  const connection = new Connection("https://api.devnet.solana.com", "confirmed");
  const walletKeypair = readKpJson(`${os.homedir()}/.config/solana/id.json`);
  const wallet = new anchor.Wallet(walletKeypair);
  const provider = new anchor.AnchorProvider(connection, wallet, { commitment: "confirmed" });
  anchor.setProvider(provider);
  
  const program = anchor.workspace.Lending as Program<Lending>;

  type Event = anchor.IdlEvents<(typeof program)["idl"]>;
  const awaitEvent = async <E extends keyof Event>(
    eventName: E,
  ): Promise<Event[E]> => {
    let listenerId: number;
    const event = await new Promise<Event[E]>((resolve) => {
      listenerId = program.addEventListener(eventName, (event) => {
        resolve(event);
      });
    });
    await program.removeEventListener(listenerId);
    return event;
  };

  const clusterAccount = getClusterAccount();
  const TOKEN_DECIMALS = 6;

  // Main user (Alice)
  let owner: anchor.web3.Keypair;
  
  // Second user (Bob) for multi-user testing
  let bob: anchor.web3.Keypair;

  // USDC Mock Token
  let mint: PublicKey;
  let bankPda: PublicKey;
  let bankTokenPda: PublicKey;
  let userAccountPda: PublicKey;
  let userTokenAccount: PublicKey;
  let initialUserLastUpdated = 0n;

  // SOL Bank (using NATIVE_MINT / Wrapped SOL)
  let solBankPda: PublicKey;
  let solBankTokenPda: PublicKey;
  let ownerSolTokenAccount: PublicKey;

  // Bob's accounts
  let bobUserAccountPda: PublicKey;
  let bobUsdcTokenAccount: PublicKey;

  // Track deposited amounts for state management
  let ownerUsdcDeposited = 0n;
  let ownerSolDeposited = 0n;
  let bobUsdcDeposited = 0n;

  // Computation definition flags (initialize only once)
  let depositCompDefInitialized = false;
  let withdrawCompDefInitialized = false;

  before(async () => {
    console.log("\n========================================");
    console.log("Setting up Phase 1 Tests: Deposit & Withdraw");
    console.log("========================================\n");

    // Load main user (Alice)
    owner = readKpJson(`${os.homedir()}/.config/solana/id.json`);
    console.log("Alice (owner) public key:", owner.publicKey.toBase58());

    // Create second user (Bob)
    bob = anchor.web3.Keypair.generate();
    console.log("Bob public key:", bob.publicKey.toBase58());

    // Check Alice's balance (skip airdrop on devnet - use existing funds)
    const latestBalance = await connection.getBalance(owner.publicKey);
    console.log(`Alice balance: ${latestBalance / LAMPORTS_PER_SOL} SOL`);
    
    if (latestBalance < 0.5 * LAMPORTS_PER_SOL) {
      throw new Error("Alice needs at least 0.5 SOL on devnet. Please fund the wallet.");
    }

    // Fund Bob using transfer from Alice (devnet airdrops are rate-limited)
    const bobFundAmount = 0.1 * LAMPORTS_PER_SOL;
    const transferTx = new anchor.web3.Transaction().add(
      SystemProgram.transfer({
        fromPubkey: owner.publicKey,
        toPubkey: bob.publicKey,
        lamports: bobFundAmount,
      })
    );
    await provider.sendAndConfirm(transferTx, [owner]);
    console.log(`Funded Bob with ${bobFundAmount / LAMPORTS_PER_SOL} SOL from Alice`);

    // Create USDC mock mint
    mint = await createMint(
      connection,
      owner,
      owner.publicKey,
      owner.publicKey,
      TOKEN_DECIMALS,
    );
    console.log("USDC Mint created:", mint.toBase58());

    // Create Alice's USDC token account
    const userAta = await getOrCreateAssociatedTokenAccount(
      connection,
      owner,
      mint,
      owner.publicKey,
    );
    userTokenAccount = userAta.address;

    // Create Bob's USDC token account
    const bobUsdcAta = await getOrCreateAssociatedTokenAccount(
      connection,
      owner, // Alice pays for creation
      mint,
      bob.publicKey,
    );
    bobUsdcTokenAccount = bobUsdcAta.address;

    // Mint USDC to both users
    await mintTo(connection, owner, mint, userTokenAccount, owner, 10_000_000); // 10 USDC to Alice
    await mintTo(connection, owner, mint, bobUsdcTokenAccount, owner, 5_000_000); // 5 USDC to Bob
    console.log("Minted USDC to Alice (10) and Bob (5)");

    // Derive PDAs for USDC Bank
    bankPda = PublicKey.findProgramAddressSync(
      [mint.toBuffer()],
      program.programId,
    )[0];
    bankTokenPda = PublicKey.findProgramAddressSync(
      [Buffer.from("treasury"), mint.toBuffer()],
      program.programId,
    )[0];

    // Derive PDAs for SOL Bank (using NATIVE_MINT)
    solBankPda = PublicKey.findProgramAddressSync(
      [NATIVE_MINT.toBuffer()],
      program.programId,
    )[0];
    solBankTokenPda = PublicKey.findProgramAddressSync(
      [Buffer.from("treasury"), NATIVE_MINT.toBuffer()],
      program.programId,
    )[0];

    // Derive User Account PDAs
    userAccountPda = PublicKey.findProgramAddressSync(
      [owner.publicKey.toBuffer()],
      program.programId,
    )[0];
    bobUserAccountPda = PublicKey.findProgramAddressSync(
      [bob.publicKey.toBuffer()],
      program.programId,
    )[0];

    // Get Alice's wrapped SOL token account address
    ownerSolTokenAccount = await getAssociatedTokenAddress(
      NATIVE_MINT,
      owner.publicKey,
    );

    console.log("\n✅ Setup complete");
    console.log("USDC Bank PDA:", bankPda.toBase58());
    console.log("SOL Bank PDA:", solBankPda.toBase58());
    console.log("Alice User PDA:", userAccountPda.toBase58());
    console.log("Bob User PDA:", bobUserAccountPda.toBase58());
  });


  // ============================================
  // SECTION 1: Initialize Banks and User Accounts
  // ============================================

  describe("1. Initialize Banks and User Accounts", () => {
    it("1.1 Initialize USDC Bank", async () => {
      const liquidationThreshold = new anchor.BN(9000); // 90%
      const maxLtv = new anchor.BN(8000); // 80%

      const bankSig = await program.methods
        .processInitBank(liquidationThreshold, maxLtv)
        .accountsPartial({
          signer: owner.publicKey,
          mint,
          bank: bankPda,
          bankTokenAccount: bankTokenPda,
          tokenProgram: TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
        })
        .signers([owner])
        .rpc({ commitment: "confirmed" });
      console.log("Init USDC bank signature:", bankSig);

      const bankAccount = await program.account.bank.fetch(bankPda);
      expect(bankAccount.authority.toBase58()).to.equal(owner.publicKey.toBase58());
      expect(bankAccount.mintAddress.toBase58()).to.equal(mint.toBase58());
      expect(bankAccount.totalDeposits.every((byte: number) => byte === 0)).to.be.true;
      console.log("✅ USDC Bank initialized");
    });

    it("1.2 Initialize SOL Bank (Wrapped SOL)", async () => {
      const liquidationThreshold = new anchor.BN(8500); // 85%
      const maxLtv = new anchor.BN(7500); // 75%

      const bankSig = await program.methods
        .processInitBank(liquidationThreshold, maxLtv)
        .accountsPartial({
          signer: owner.publicKey,
          mint: NATIVE_MINT,
          bank: solBankPda,
          bankTokenAccount: solBankTokenPda,
          tokenProgram: TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
        })
        .signers([owner])
        .rpc({ commitment: "confirmed" });
      console.log("Init SOL bank signature:", bankSig);

      const bankAccount = await program.account.bank.fetch(solBankPda);
      expect(bankAccount.authority.toBase58()).to.equal(owner.publicKey.toBase58());
      expect(bankAccount.mintAddress.toBase58()).to.equal(NATIVE_MINT.toBase58());
      console.log("✅ SOL Bank initialized");
    });

    it("1.3 Initialize Alice's User Account", async () => {
      const userSig = await program.methods
        .processInitUser(mint)
        .accountsPartial({
          signer: owner.publicKey,
          userAccount: userAccountPda,
          systemProgram: SystemProgram.programId,
        })
        .signers([owner])
        .rpc({ commitment: "confirmed" });
      console.log("Init Alice user account signature:", userSig);

      const userAccount = await program.account.user.fetch(userAccountPda);
      expect(userAccount.owner.toBase58()).to.equal(owner.publicKey.toBase58());
      expect(userAccount.depositedUsdc.every((byte: number) => byte === 0)).to.be.true;
      expect(userAccount.depositedSol.every((byte: number) => byte === 0)).to.be.true;
      initialUserLastUpdated = BigInt(userAccount.lastUpdated.toString());
      console.log("✅ Alice's User Account initialized");
    });

    it("1.4 Initialize Bob's User Account", async () => {
      const userSig = await program.methods
        .processInitUser(mint)
        .accountsPartial({
          signer: bob.publicKey,
          userAccount: bobUserAccountPda,
          systemProgram: SystemProgram.programId,
        })
        .signers([bob])
        .rpc({ commitment: "confirmed" });
      console.log("Init Bob user account signature:", userSig);

      const userAccount = await program.account.user.fetch(bobUserAccountPda);
      expect(userAccount.owner.toBase58()).to.equal(bob.publicKey.toBase58());
      console.log("✅ Bob's User Account initialized");
    });

    it("1.5 Initialize Deposit Computation Definition", async () => {
      const initSig = await initDepositCompDef(program, owner, false, false);
      console.log("✅ Deposit comp def initialized:", initSig);
      depositCompDefInitialized = true;
    });

    it("1.6 Initialize Withdraw Computation Definition", async () => {
      const initSig = await initWithdrawCompDef(program, owner, false, false);
      console.log("✅ Withdraw comp def initialized:", initSig);
      withdrawCompDefInitialized = true;
    });
  });

  // ============================================
  // SECTION 2: USDC Deposits
  // ============================================

  describe("2. USDC Deposits", () => {
    it("2.1 Alice deposits 1 USDC", async () => {
      // Comp def should already be initialized in Section 1
      console.log("Starting Alice USDC deposit...");

      const depositAmount = 1_000_000n; // 1 USDC

      const mxePublicKey = await getMXEPublicKeyWithRetry(provider, program.programId);
      const privateKey = x25519.utils.randomSecretKey();
      const publicKey = x25519.getPublicKey(privateKey);
      const sharedSecret = x25519.getSharedSecret(privateKey, mxePublicKey);
      const cipher = new RescueCipher(sharedSecret);

      // Initial state: all zeros (first deposit)
      const statePlaintext = [0n, 0n, 0n, 0n];
      const nonce = randomBytes(16);
      const stateCiphertext = cipher.encrypt(statePlaintext, nonce);
      const computationOffset = new anchor.BN(randomBytes(8), "hex");

      const depositEventPromise = awaitEvent("depositEvent");

      const queueSig = await program.methods
        .depositUsdcEncrypted(
          computationOffset,
          new anchor.BN(depositAmount.toString()),
          Array.from(publicKey),
          new anchor.BN(deserializeLE(nonce).toString()),
          Array.from(stateCiphertext[0]),
          Array.from(stateCiphertext[1]),
          Array.from(stateCiphertext[2]),
          Array.from(stateCiphertext[3]),
        )
        .accountsPartial({
          signer: owner.publicKey,
          mint,
          bank: bankPda,
          bankTokenAccount: bankTokenPda,
          userAccount: userAccountPda,
          userTokenAccount,
          tokenProgram: TOKEN_PROGRAM_ID,
          associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
          computationAccount: getComputationAccAddress(program.programId, computationOffset),
          clusterAccount,
          mxeAccount: getMXEAccAddress(program.programId),
          mempoolAccount: getMempoolAccAddress(program.programId),
          executingPool: getExecutingPoolAccAddress(program.programId),
          compDefAccount: getCompDefAccAddress(
            program.programId,
            Buffer.from(getCompDefAccOffset("deposit_encrypted")).readUInt32LE(),
          ),
        })
        .signers([owner])
        .rpc({ skipPreflight: true, commitment: "confirmed" });
      console.log("Alice USDC deposit queue signature", queueSig);

      await awaitComputationFinalization(provider, computationOffset, program.programId, "confirmed");

      const depositEvent = await depositEventPromise;
      const bankAccount = await program.account.bank.fetch(bankPda);
      const userAccount = await program.account.user.fetch(userAccountPda);

      // Verify encrypted state can be decrypted correctly
      const ciphertextBundle = [
        Array.from(bankAccount.totalDeposits),
        Array.from(bankAccount.totalDepositShares),
        Array.from(userAccount.depositedUsdc),
        Array.from(userAccount.depositedUsdcShares),
      ];
      const decrypted = cipher.decrypt(ciphertextBundle, Uint8Array.from(depositEvent.nonce));
      expect(decrypted[0]).to.equal(depositAmount);
      expect(decrypted[2]).to.equal(depositAmount);

      // Verify token transfer
      const bankTokenInfo = await getAccount(connection, bankTokenPda);
      expect(bankTokenInfo.amount).to.equal(depositAmount);

      ownerUsdcDeposited = depositAmount;
      console.log(`✅ Alice deposited ${depositAmount} USDC`);
    });

    it("2.2 Bob deposits 1.5 USDC", async () => {
      const depositAmount = 1_500_000n; // 1.5 USDC

      const mxePublicKey = await getMXEPublicKeyWithRetry(provider, program.programId);
      const privateKey = x25519.utils.randomSecretKey();
      const publicKey = x25519.getPublicKey(privateKey);
      const sharedSecret = x25519.getSharedSecret(privateKey, mxePublicKey);
      const cipher = new RescueCipher(sharedSecret);

      // Bank has Alice's deposit, but Bob's user state is 0
      const bankTotal = ownerUsdcDeposited;
      const statePlaintext = [bankTotal, bankTotal, 0n, 0n];
      const nonce = randomBytes(16);
      const stateCiphertext = cipher.encrypt(statePlaintext, nonce);
      const computationOffset = new anchor.BN(randomBytes(8), "hex");

      const depositEventPromise = awaitEvent("depositEvent");

      const queueSig = await program.methods
        .depositUsdcEncrypted(
          computationOffset,
          new anchor.BN(depositAmount.toString()),
          Array.from(publicKey),
          new anchor.BN(deserializeLE(nonce).toString()),
          Array.from(stateCiphertext[0]),
          Array.from(stateCiphertext[1]),
          Array.from(stateCiphertext[2]),
          Array.from(stateCiphertext[3]),
        )
        .accountsPartial({
          signer: bob.publicKey,
          mint,
          bank: bankPda,
          bankTokenAccount: bankTokenPda,
          userAccount: bobUserAccountPda,
          userTokenAccount: bobUsdcTokenAccount,
          tokenProgram: TOKEN_PROGRAM_ID,
          associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
          computationAccount: getComputationAccAddress(program.programId, computationOffset),
          clusterAccount,
          mxeAccount: getMXEAccAddress(program.programId),
          mempoolAccount: getMempoolAccAddress(program.programId),
          executingPool: getExecutingPoolAccAddress(program.programId),
          compDefAccount: getCompDefAccAddress(
            program.programId,
            Buffer.from(getCompDefAccOffset("deposit_encrypted")).readUInt32LE(),
          ),
        })
        .signers([bob])
        .rpc({ skipPreflight: true, commitment: "confirmed" });
      console.log("Bob USDC deposit queue signature", queueSig);

      await awaitComputationFinalization(provider, computationOffset, program.programId, "confirmed");
      await depositEventPromise;

      // Verify bank total increased
      const bankTokenInfo = await getAccount(connection, bankTokenPda);
      const expectedBankTotal = ownerUsdcDeposited + depositAmount;
      expect(bankTokenInfo.amount).to.equal(expectedBankTotal);

      bobUsdcDeposited = depositAmount;
      console.log(`✅ Bob deposited ${depositAmount} USDC. Bank total: ${expectedBankTotal}`);
    });
  });

  // ============================================
  // SECTION 3: USDC Withdrawals
  // ============================================

  describe("3. USDC Withdrawals", () => {
    it("3.1 Alice withdraws 0.5 USDC", async () => {
      // Comp def should already be initialized in Section 1
      console.log("Starting Alice USDC withdrawal...");

      const withdrawAmount = 500_000n; // 0.5 USDC

      const mxePublicKey = await getMXEPublicKeyWithRetry(provider, program.programId);
      const privateKey = x25519.utils.randomSecretKey();
      const publicKey = x25519.getPublicKey(privateKey);
      const sharedSecret = x25519.getSharedSecret(privateKey, mxePublicKey);
      const cipher = new RescueCipher(sharedSecret);

      // Current state: bank has both deposits, Alice has her deposit
      const bankTotal = ownerUsdcDeposited + bobUsdcDeposited;
      const statePlaintext = [bankTotal, bankTotal, ownerUsdcDeposited, ownerUsdcDeposited];
      const nonce = randomBytes(16);
      const stateCiphertext = cipher.encrypt(statePlaintext, nonce);
      const computationOffset = new anchor.BN(randomBytes(8), "hex");

      const withdrawEventPromise = awaitEvent("withdrawEvent");
      const aliceTokenBefore = await getAccount(connection, userTokenAccount);

      const queueSig = await program.methods
        .withdrawUsdcEncrypted(
          computationOffset,
          new anchor.BN(withdrawAmount.toString()),
          Array.from(publicKey),
          new anchor.BN(deserializeLE(nonce).toString()),
          Array.from(stateCiphertext[0]),
          Array.from(stateCiphertext[1]),
          Array.from(stateCiphertext[2]),
          Array.from(stateCiphertext[3]),
        )
        .accountsPartial({
          signer: owner.publicKey,
          mint,
          bank: bankPda,
          bankTokenAccount: bankTokenPda,
          userAccount: userAccountPda,
          userTokenAccount,
          tokenProgram: TOKEN_PROGRAM_ID,
          associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
          computationAccount: getComputationAccAddress(program.programId, computationOffset),
          clusterAccount,
          mxeAccount: getMXEAccAddress(program.programId),
          mempoolAccount: getMempoolAccAddress(program.programId),
          executingPool: getExecutingPoolAccAddress(program.programId),
          compDefAccount: getCompDefAccAddress(
            program.programId,
            Buffer.from(getCompDefAccOffset("withdraw_encrypted")).readUInt32LE(),
          ),
        })
        .signers([owner])
        .rpc({ skipPreflight: true, commitment: "confirmed" });
      console.log("Alice USDC withdraw queue signature", queueSig);

      await awaitComputationFinalization(provider, computationOffset, program.programId, "confirmed");
      await withdrawEventPromise;

      // Verify Alice received tokens
      const aliceTokenAfter = await getAccount(connection, userTokenAccount);
      expect(aliceTokenAfter.amount - aliceTokenBefore.amount).to.equal(withdrawAmount);

      // Verify bank total decreased
      const bankTokenInfo = await getAccount(connection, bankTokenPda);
      const expectedBankTotal = ownerUsdcDeposited + bobUsdcDeposited - withdrawAmount;
      expect(bankTokenInfo.amount).to.equal(expectedBankTotal);

      ownerUsdcDeposited -= withdrawAmount;
      console.log(`✅ Alice withdrew ${withdrawAmount} USDC. Remaining: ${ownerUsdcDeposited}`);
    });

    it("3.2 Bob withdraws all his USDC (1.5 USDC)", async () => {
      const withdrawAmount = bobUsdcDeposited; // All of Bob's deposit

      const mxePublicKey = await getMXEPublicKeyWithRetry(provider, program.programId);
      const privateKey = x25519.utils.randomSecretKey();
      const publicKey = x25519.getPublicKey(privateKey);
      const sharedSecret = x25519.getSharedSecret(privateKey, mxePublicKey);
      const cipher = new RescueCipher(sharedSecret);

      const bankTotal = ownerUsdcDeposited + bobUsdcDeposited;
      const statePlaintext = [bankTotal, bankTotal, bobUsdcDeposited, bobUsdcDeposited];
      const nonce = randomBytes(16);
      const stateCiphertext = cipher.encrypt(statePlaintext, nonce);
      const computationOffset = new anchor.BN(randomBytes(8), "hex");

      const withdrawEventPromise = awaitEvent("withdrawEvent");
      const bobTokenBefore = await getAccount(connection, bobUsdcTokenAccount);

      const queueSig = await program.methods
        .withdrawUsdcEncrypted(
          computationOffset,
          new anchor.BN(withdrawAmount.toString()),
          Array.from(publicKey),
          new anchor.BN(deserializeLE(nonce).toString()),
          Array.from(stateCiphertext[0]),
          Array.from(stateCiphertext[1]),
          Array.from(stateCiphertext[2]),
          Array.from(stateCiphertext[3]),
        )
        .accountsPartial({
          signer: bob.publicKey,
          mint,
          bank: bankPda,
          bankTokenAccount: bankTokenPda,
          userAccount: bobUserAccountPda,
          userTokenAccount: bobUsdcTokenAccount,
          tokenProgram: TOKEN_PROGRAM_ID,
          associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
          computationAccount: getComputationAccAddress(program.programId, computationOffset),
          clusterAccount,
          mxeAccount: getMXEAccAddress(program.programId),
          mempoolAccount: getMempoolAccAddress(program.programId),
          executingPool: getExecutingPoolAccAddress(program.programId),
          compDefAccount: getCompDefAccAddress(
            program.programId,
            Buffer.from(getCompDefAccOffset("withdraw_encrypted")).readUInt32LE(),
          ),
        })
        .signers([bob])
        .rpc({ skipPreflight: true, commitment: "confirmed" });
      console.log("Bob USDC withdraw queue signature", queueSig);

      await awaitComputationFinalization(provider, computationOffset, program.programId, "confirmed");
      await withdrawEventPromise;

      // Verify Bob received tokens
      const bobTokenAfter = await getAccount(connection, bobUsdcTokenAccount);
      expect(bobTokenAfter.amount - bobTokenBefore.amount).to.equal(withdrawAmount);

      bobUsdcDeposited = 0n;
      console.log(`✅ Bob withdrew all ${withdrawAmount} USDC. Remaining: 0`);
    });
  });

  // ============================================
  // SECTION 4: SOL Deposits & Withdrawals
  // ============================================

  describe("4. SOL (Wrapped SOL) Deposits & Withdrawals", () => {
    it("4.1 Alice deposits 0.5 SOL", async () => {
      const depositAmount = BigInt(0.5 * LAMPORTS_PER_SOL); // 0.5 SOL

      // Create wrapped SOL account for Alice and fund it
      const createAtaIx = createAssociatedTokenAccountInstruction(
        owner.publicKey,
        ownerSolTokenAccount,
        owner.publicKey,
        NATIVE_MINT,
      );

      const transferIx = SystemProgram.transfer({
        fromPubkey: owner.publicKey,
        toPubkey: ownerSolTokenAccount,
        lamports: Number(depositAmount),
      });

      const syncIx = createSyncNativeInstruction(ownerSolTokenAccount);

      const tx = new anchor.web3.Transaction()
        .add(createAtaIx)
        .add(transferIx)
        .add(syncIx);

      await provider.sendAndConfirm(tx, [owner]);
      console.log("Created and funded Alice's WSOL account");

      const mxePublicKey = await getMXEPublicKeyWithRetry(provider, program.programId);
      const privateKey = x25519.utils.randomSecretKey();
      const publicKey = x25519.getPublicKey(privateKey);
      const sharedSecret = x25519.getSharedSecret(privateKey, mxePublicKey);
      const cipher = new RescueCipher(sharedSecret);

      // Initial state for SOL bank (first deposit)
      const statePlaintext = [0n, 0n, 0n, 0n];
      const nonce = randomBytes(16);
      const stateCiphertext = cipher.encrypt(statePlaintext, nonce);
      const computationOffset = new anchor.BN(randomBytes(8), "hex");

      const depositEventPromise = awaitEvent("depositEvent");

      const queueSig = await program.methods
        .depositUsdcEncrypted(
          computationOffset,
          new anchor.BN(depositAmount.toString()),
          Array.from(publicKey),
          new anchor.BN(deserializeLE(nonce).toString()),
          Array.from(stateCiphertext[0]),
          Array.from(stateCiphertext[1]),
          Array.from(stateCiphertext[2]),
          Array.from(stateCiphertext[3]),
        )
        .accountsPartial({
          signer: owner.publicKey,
          mint: NATIVE_MINT,
          bank: solBankPda,
          bankTokenAccount: solBankTokenPda,
          userAccount: userAccountPda,
          userTokenAccount: ownerSolTokenAccount,
          tokenProgram: TOKEN_PROGRAM_ID,
          associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
          computationAccount: getComputationAccAddress(program.programId, computationOffset),
          clusterAccount,
          mxeAccount: getMXEAccAddress(program.programId),
          mempoolAccount: getMempoolAccAddress(program.programId),
          executingPool: getExecutingPoolAccAddress(program.programId),
          compDefAccount: getCompDefAccAddress(
            program.programId,
            Buffer.from(getCompDefAccOffset("deposit_encrypted")).readUInt32LE(),
          ),
        })
        .signers([owner])
        .rpc({ skipPreflight: true, commitment: "confirmed" });
      console.log("Alice SOL deposit queue signature", queueSig);

      await awaitComputationFinalization(provider, computationOffset, program.programId, "confirmed");
      await depositEventPromise;

      // Verify SOL bank received tokens
      const bankTokenInfo = await getAccount(connection, solBankTokenPda);
      expect(bankTokenInfo.amount).to.equal(depositAmount);

      ownerSolDeposited = depositAmount;
      console.log(`✅ Alice deposited ${Number(depositAmount) / LAMPORTS_PER_SOL} SOL`);
    });

    it("4.2 Alice withdraws 0.2 SOL", async () => {
      const withdrawAmount = BigInt(0.2 * LAMPORTS_PER_SOL);

      const mxePublicKey = await getMXEPublicKeyWithRetry(provider, program.programId);
      const privateKey = x25519.utils.randomSecretKey();
      const publicKey = x25519.getPublicKey(privateKey);
      const sharedSecret = x25519.getSharedSecret(privateKey, mxePublicKey);
      const cipher = new RescueCipher(sharedSecret);

      const statePlaintext = [ownerSolDeposited, ownerSolDeposited, ownerSolDeposited, ownerSolDeposited];
      const nonce = randomBytes(16);
      const stateCiphertext = cipher.encrypt(statePlaintext, nonce);
      const computationOffset = new anchor.BN(randomBytes(8), "hex");

      const withdrawEventPromise = awaitEvent("withdrawEvent");
      const aliceTokenBefore = await getAccount(connection, ownerSolTokenAccount);

      const queueSig = await program.methods
        .withdrawUsdcEncrypted(
          computationOffset,
          new anchor.BN(withdrawAmount.toString()),
          Array.from(publicKey),
          new anchor.BN(deserializeLE(nonce).toString()),
          Array.from(stateCiphertext[0]),
          Array.from(stateCiphertext[1]),
          Array.from(stateCiphertext[2]),
          Array.from(stateCiphertext[3]),
        )
        .accountsPartial({
          signer: owner.publicKey,
          mint: NATIVE_MINT,
          bank: solBankPda,
          bankTokenAccount: solBankTokenPda,
          userAccount: userAccountPda,
          userTokenAccount: ownerSolTokenAccount,
          tokenProgram: TOKEN_PROGRAM_ID,
          associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
          computationAccount: getComputationAccAddress(program.programId, computationOffset),
          clusterAccount,
          mxeAccount: getMXEAccAddress(program.programId),
          mempoolAccount: getMempoolAccAddress(program.programId),
          executingPool: getExecutingPoolAccAddress(program.programId),
          compDefAccount: getCompDefAccAddress(
            program.programId,
            Buffer.from(getCompDefAccOffset("withdraw_encrypted")).readUInt32LE(),
          ),
        })
        .signers([owner])
        .rpc({ skipPreflight: true, commitment: "confirmed" });
      console.log("Alice SOL withdraw queue signature", queueSig);

      await awaitComputationFinalization(provider, computationOffset, program.programId, "confirmed");
      await withdrawEventPromise;

      // Verify Alice received SOL tokens
      const aliceTokenAfter = await getAccount(connection, ownerSolTokenAccount);
      expect(aliceTokenAfter.amount - aliceTokenBefore.amount).to.equal(withdrawAmount);

      // Verify bank total decreased
      const bankTokenInfo = await getAccount(connection, solBankTokenPda);
      expect(bankTokenInfo.amount).to.equal(ownerSolDeposited - withdrawAmount);

      ownerSolDeposited -= withdrawAmount;
      console.log(`✅ Alice withdrew ${Number(withdrawAmount) / LAMPORTS_PER_SOL} SOL. Remaining: ${Number(ownerSolDeposited) / LAMPORTS_PER_SOL} SOL`);
    });
  });

  // ============================================
  // SECTION 5: Final State Verification
  // ============================================

  describe("5. Final State Verification", () => {
    it("5.1 Verify final bank states", async () => {
      const usdcBankToken = await getAccount(connection, bankTokenPda);
      const solBankToken = await getAccount(connection, solBankTokenPda);

      console.log("\n📊 Final Bank States:");
      console.log(`USDC Bank Total: ${usdcBankToken.amount} (${Number(usdcBankToken.amount) / 1_000_000} USDC)`);
      console.log(`SOL Bank Total: ${solBankToken.amount} (${Number(solBankToken.amount) / LAMPORTS_PER_SOL} SOL)`);

      // Verify USDC bank has only Alice's remaining deposit (Bob withdrew all)
      expect(usdcBankToken.amount).to.equal(ownerUsdcDeposited);
      
      // Verify SOL bank has Alice's remaining SOL
      expect(solBankToken.amount).to.equal(ownerSolDeposited);

      console.log("✅ Bank states verified correctly");
    });

    it("5.2 Verify user accounts have encrypted data", async () => {
      const aliceAccount = await program.account.user.fetch(userAccountPda);
      const bobAccount = await program.account.user.fetch(bobUserAccountPda);

      console.log("\n📊 User Account Encryption Status:");
      
      // Alice should have non-zero encrypted USDC and SOL deposits
      const aliceHasUsdcDeposit = !aliceAccount.depositedUsdc.every((b: number) => b === 0);
      const aliceHasSolDeposit = !aliceAccount.depositedSol.every((b: number) => b === 0);
      
      console.log("Alice has encrypted USDC deposit:", aliceHasUsdcDeposit);
      console.log("Alice has encrypted SOL deposit:", aliceHasSolDeposit);
      
      // Bob withdrew all, but his encrypted state might still have the withdrawal result
      console.log("Bob's account exists:", bobAccount.owner.toBase58() === bob.publicKey.toBase58());

      expect(aliceHasUsdcDeposit).to.be.true;
      expect(aliceHasSolDeposit).to.be.true;
      
      console.log("\n✅ Phase 1 Tests Complete!");
      console.log("========================================");
      console.log("Summary:");
      console.log("- USDC Bank: Initialized, deposits & withdrawals working");
      console.log("- SOL Bank: Initialized, deposits & withdrawals working");
      console.log("- Multi-user: Alice and Bob both successfully used the protocol");
      console.log("- All balances stored encrypted on-chain");
      console.log("========================================\n");
    });
  });

  // Note: Borrow and Repay tests require Pyth oracle price feeds.
  // For localnet testing, you'll need to set up mock Pyth price accounts.
  // The following test is a placeholder that demonstrates the flow.
  // Uncomment and configure Pyth price accounts for full integration testing.

  /*
  it("processes an encrypted borrow against collateral", async () => {
    const initSig = await initBorrowCompDef(program, owner, false, false);
    console.log("borrow_encrypted computation definition signature", initSig);

    // For this test, user has 500_000 USDC deposited as collateral from previous tests
    // They want to borrow some tokens against it
    const borrowAmount = 100_000n; // Borrow amount

    const mxePublicKey = await getMXEPublicKeyWithRetry(provider, program.programId);
    const privateKey = x25519.utils.randomSecretKey();
    const publicKey = x25519.getPublicKey(privateKey);
    const sharedSecret = x25519.getSharedSecret(privateKey, mxePublicKey);
    const cipher = new RescueCipher(sharedSecret);

    // Encrypt the borrow state input
    // BorrowStateInput: { user_deposited_collateral, user_borrowed, user_borrowed_shares, total_borrowed, total_borrowed_shares }
    const collateralAmount = 500_000n; // From previous deposit/withdraw tests
    const statePlaintext = [collateralAmount, 0n, 0n, 0n, 0n]; // No borrows yet
    const nonce = randomBytes(16);
    const stateCiphertext = cipher.encrypt(statePlaintext, nonce);
    const computationOffset = new anchor.BN(randomBytes(8), "hex");

    const borrowEventPromise = awaitEvent("borrowEvent");

    // Note: priceUpdate account needs to be a valid Pyth price feed account
    // For localnet, you need to create/mock this account
    const queueSig = await program.methods
      .borrowUsdcEncrypted(
        computationOffset,
        new anchor.BN(borrowAmount.toString()),
        Array.from(publicKey),
        new anchor.BN(deserializeLE(nonce).toString()),
        Array.from(stateCiphertext[0]), // user_deposited_collateral
        Array.from(stateCiphertext[1]), // user_borrowed
        Array.from(stateCiphertext[2]), // user_borrowed_shares
        Array.from(stateCiphertext[3]), // total_borrowed
        Array.from(stateCiphertext[4]), // total_borrowed_shares
      )
      .accounts({
        signer: owner.publicKey,
        mint,
        bank: bankPda,
        bankTokenAccount: bankTokenPda,
        userAccount: userAccountPda,
        userTokenAccount,
        priceUpdate: PYTH_PRICE_ACCOUNT, // Need valid Pyth account
        tokenProgram: TOKEN_PROGRAM_ID,
        associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
        systemProgram: SystemProgram.programId,
      })
      .accountsPartial({
        computationAccount: getComputationAccAddress(program.programId, computationOffset),
        clusterAccount,
        mxeAccount: getMXEAccAddress(program.programId),
        mempoolAccount: getMempoolAccAddress(program.programId),
        executingPool: getExecutingPoolAccAddress(program.programId),
        compDefAccount: getCompDefAccAddress(
          program.programId,
          Buffer.from(getCompDefAccOffset("borrow_encrypted")).readUInt32LE(),
        ),
      })
      .signers([owner])
      .rpc({ skipPreflight: true, commitment: "confirmed" });
    console.log("borrow_encrypted queue signature", queueSig);

    const finalizeSig = await awaitComputationFinalization(
      provider,
      computationOffset,
      program.programId,
      "confirmed",
    );
    console.log("borrow_encrypted finalize signature", finalizeSig);

    const borrowEvent = await borrowEventPromise;
    console.log("Borrow event:", borrowEvent);
  });

  it("processes an encrypted repayment", async () => {
    const initSig = await initRepayCompDef(program, owner, false, false);
    console.log("repay_encrypted computation definition signature", initSig);

    // Repay half of what was borrowed
    const repayAmount = 50_000n;

    const mxePublicKey = await getMXEPublicKeyWithRetry(provider, program.programId);
    const privateKey = x25519.utils.randomSecretKey();
    const publicKey = x25519.getPublicKey(privateKey);
    const sharedSecret = x25519.getSharedSecret(privateKey, mxePublicKey);
    const cipher = new RescueCipher(sharedSecret);

    // Encrypt the repay state input
    // RepayStateInput: { user_borrowed, user_borrowed_shares, total_borrowed, total_borrowed_shares, user_deposited_collateral }
    const borrowedAmount = 100_000n; // From previous borrow
    const collateralAmount = 500_000n;
    const statePlaintext = [borrowedAmount, borrowedAmount, borrowedAmount, borrowedAmount, collateralAmount];
    const nonce = randomBytes(16);
    const stateCiphertext = cipher.encrypt(statePlaintext, nonce);
    const computationOffset = new anchor.BN(randomBytes(8), "hex");

    const repayEventPromise = awaitEvent("repayEvent");

    // Note: priceUpdate account needs to be a valid Pyth price feed account
    const queueSig = await program.methods
      .repayUsdcEncrypted(
        computationOffset,
        new anchor.BN(repayAmount.toString()),
        Array.from(publicKey),
        new anchor.BN(deserializeLE(nonce).toString()),
        Array.from(stateCiphertext[4]), // user_deposited_collateral (first in instruction)
        Array.from(stateCiphertext[0]), // user_borrowed
        Array.from(stateCiphertext[1]), // user_borrowed_shares
        Array.from(stateCiphertext[2]), // total_borrowed
        Array.from(stateCiphertext[3]), // total_borrowed_shares
      )
      .accounts({
        signer: owner.publicKey,
        mint,
        bank: bankPda,
        bankTokenAccount: bankTokenPda,
        userAccount: userAccountPda,
        userTokenAccount,
        priceUpdate: PYTH_PRICE_ACCOUNT, // Need valid Pyth account
        tokenProgram: TOKEN_PROGRAM_ID,
        associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
        systemProgram: SystemProgram.programId,
      })
      .accountsPartial({
        computationAccount: getComputationAccAddress(program.programId, computationOffset),
        clusterAccount,
        mxeAccount: getMXEAccAddress(program.programId),
        mempoolAccount: getMempoolAccAddress(program.programId),
        executingPool: getExecutingPoolAccAddress(program.programId),
        compDefAccount: getCompDefAccAddress(
          program.programId,
          Buffer.from(getCompDefAccOffset("repay_encrypted")).readUInt32LE(),
        ),
      })
      .signers([owner])
      .rpc({ skipPreflight: true, commitment: "confirmed" });
    console.log("repay_encrypted queue signature", queueSig);

    const finalizeSig = await awaitComputationFinalization(
      provider,
      computationOffset,
      program.programId,
      "confirmed",
    );
    console.log("repay_encrypted finalize signature", finalizeSig);

    const repayEvent = await repayEventPromise;
    const userAccount = await program.account.user.fetch(userAccountPda);
    const bankAccount = await program.account.bank.fetch(bankPda);

    // Decrypt the updated state
    const ciphertextBundle = [
      Array.from(userAccount.borrowedUsdc),
      Array.from(userAccount.borrowedUsdcShares),
      Array.from(bankAccount.totalBorrowed),
      Array.from(bankAccount.totalBorrowedShares),
    ];
    const decrypted = cipher.decrypt(ciphertextBundle, Uint8Array.from(repayEvent.nonce));
    
    // After repaying 50_000 from 100_000, should have 50_000 borrowed remaining
    const expectedRemaining = borrowedAmount - repayAmount;
    expect(decrypted[0]).to.equal(expectedRemaining);
    expect(decrypted[1]).to.equal(expectedRemaining); // shares
    
    console.log("Repay successful - remaining borrowed:", decrypted[0]);
  });
  */


  async function initDepositCompDef(
    program: Program<Lending>,
    owner: anchor.web3.Keypair,
    uploadRawCircuit: boolean,
    offchainSource: boolean,
  ): Promise<string> {
    const baseSeedCompDefAcc = getArciumAccountBaseSeed(
      "ComputationDefinitionAccount",
    );
    const offset = getCompDefAccOffset("deposit_encrypted");

    const compDefPDA = PublicKey.findProgramAddressSync(
      [baseSeedCompDefAcc, program.programId.toBuffer(), offset],
      getArciumProgAddress(),
    )[0];

    const sig = await program.methods
      .initDepositCompDef()
      .accounts({
        compDefAccount: compDefPDA,
        payer: owner.publicKey,
        mxeAccount: getMXEAccAddress(program.programId),
      })
      .signers([owner])
      .rpc({ commitment: "confirmed" });

    if (uploadRawCircuit) {
      const rawCircuit = fs.readFileSync("build/deposit_encrypted.arcis");
      await uploadCircuit(
        provider,
        "deposit_encrypted",
        program.programId,
        rawCircuit,
        true,
      );
    } else if (!offchainSource) {
      const finalizeTx = await buildFinalizeCompDefTx(
        provider,
        Buffer.from(offset).readUInt32LE(),
        program.programId,
      );
      const latestBlockhash = await provider.connection.getLatestBlockhash();
      finalizeTx.recentBlockhash = latestBlockhash.blockhash;
      finalizeTx.lastValidBlockHeight = latestBlockhash.lastValidBlockHeight;
      finalizeTx.sign(owner);
      await provider.sendAndConfirm(finalizeTx);
    }

    return sig;
  }

  async function initWithdrawCompDef(
    program: Program<Lending>,
    owner: anchor.web3.Keypair,
    uploadRawCircuit: boolean,
    offchainSource: boolean,
  ): Promise<string> {
    const baseSeedCompDefAcc = getArciumAccountBaseSeed(
      "ComputationDefinitionAccount",
    );
    const offset = getCompDefAccOffset("withdraw_encrypted");

    const compDefPDA = PublicKey.findProgramAddressSync(
      [baseSeedCompDefAcc, program.programId.toBuffer(), offset],
      getArciumProgAddress(),
    )[0];

    const sig = await program.methods
      .initWithdrawCompDef()
      .accounts({
        compDefAccount: compDefPDA,
        payer: owner.publicKey,
        mxeAccount: getMXEAccAddress(program.programId),
      })
      .signers([owner])
      .rpc({ commitment: "confirmed" });

    if (uploadRawCircuit) {
      const rawCircuit = fs.readFileSync("build/withdraw_encrypted.arcis");
      await uploadCircuit(
        provider,
        "withdraw_encrypted",
        program.programId,
        rawCircuit,
        true,
      );
    } else if (!offchainSource) {
      const finalizeTx = await buildFinalizeCompDefTx(
        provider,
        Buffer.from(offset).readUInt32LE(),
        program.programId,
      );
      const latestBlockhash = await provider.connection.getLatestBlockhash();
      finalizeTx.recentBlockhash = latestBlockhash.blockhash;
      finalizeTx.lastValidBlockHeight = latestBlockhash.lastValidBlockHeight;
      finalizeTx.sign(owner);
      await provider.sendAndConfirm(finalizeTx);
    }

    return sig;
  }

  async function initBorrowCompDef(
    program: Program<Lending>,
    owner: anchor.web3.Keypair,
    uploadRawCircuit: boolean,
    offchainSource: boolean,
  ): Promise<string> {
    const baseSeedCompDefAcc = getArciumAccountBaseSeed(
      "ComputationDefinitionAccount",
    );
    const offset = getCompDefAccOffset("borrow_encrypted");

    const compDefPDA = PublicKey.findProgramAddressSync(
      [baseSeedCompDefAcc, program.programId.toBuffer(), offset],
      getArciumProgAddress(),
    )[0];

    const sig = await program.methods
      .initBorrowCompDef()
      .accounts({
        compDefAccount: compDefPDA,
        payer: owner.publicKey,
        mxeAccount: getMXEAccAddress(program.programId),
      })
      .signers([owner])
      .rpc({ commitment: "confirmed" });

    if (uploadRawCircuit) {
      const rawCircuit = fs.readFileSync("build/borrow_encrypted.arcis");
      await uploadCircuit(
        provider,
        "borrow_encrypted",
        program.programId,
        rawCircuit,
        true,
      );
    } else if (!offchainSource) {
      const finalizeTx = await buildFinalizeCompDefTx(
        provider,
        Buffer.from(offset).readUInt32LE(),
        program.programId,
      );
      const latestBlockhash = await provider.connection.getLatestBlockhash();
      finalizeTx.recentBlockhash = latestBlockhash.blockhash;
      finalizeTx.lastValidBlockHeight = latestBlockhash.lastValidBlockHeight;
      finalizeTx.sign(owner);
      await provider.sendAndConfirm(finalizeTx);
    }

    return sig;
  }

  async function initRepayCompDef(
    program: Program<Lending>,
    owner: anchor.web3.Keypair,
    uploadRawCircuit: boolean,
    offchainSource: boolean,
  ): Promise<string> {
    const baseSeedCompDefAcc = getArciumAccountBaseSeed(
      "ComputationDefinitionAccount",
    );
    const offset = getCompDefAccOffset("repay_encrypted");

    const compDefPDA = PublicKey.findProgramAddressSync(
      [baseSeedCompDefAcc, program.programId.toBuffer(), offset],
      getArciumProgAddress(),
    )[0];

    const sig = await program.methods
      .initRepayCompDef()
      .accounts({
        compDefAccount: compDefPDA,
        payer: owner.publicKey,
        mxeAccount: getMXEAccAddress(program.programId),
      })
      .signers([owner])
      .rpc({ commitment: "confirmed" });

    if (uploadRawCircuit) {
      const rawCircuit = fs.readFileSync("build/repay_encrypted.arcis");
      await uploadCircuit(
        provider,
        "repay_encrypted",
        program.programId,
        rawCircuit,
        true,
      );
    } else if (!offchainSource) {
      const finalizeTx = await buildFinalizeCompDefTx(
        provider,
        Buffer.from(offset).readUInt32LE(),
        program.programId,
      );
      const latestBlockhash = await provider.connection.getLatestBlockhash();
      finalizeTx.recentBlockhash = latestBlockhash.blockhash;
      finalizeTx.lastValidBlockHeight = latestBlockhash.lastValidBlockHeight;
      finalizeTx.sign(owner);
      await provider.sendAndConfirm(finalizeTx);
    }

    return sig;
  }
});

async function getMXEPublicKeyWithRetry(
  provider: anchor.AnchorProvider,
  programId: PublicKey,
  maxRetries: number = 20,
  retryDelayMs: number = 500,
): Promise<Uint8Array> {
  for (let attempt = 1; attempt <= maxRetries; attempt++) {
    try {
      const mxePublicKey = await getMXEPublicKey(provider, programId);
      if (mxePublicKey) {
        return mxePublicKey;
      }
    } catch (error) {
      console.log(`Attempt ${attempt} failed to fetch MXE public key:`, error);
    }

    if (attempt < maxRetries) {
      console.log(
        `Retrying in ${retryDelayMs}ms... (attempt ${attempt}/${maxRetries})`,
      );
      await new Promise((resolve) => setTimeout(resolve, retryDelayMs));
    }
  }

  throw new Error(
    `Failed to fetch MXE public key after ${maxRetries} attempts`,
  );
}
