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

function readKpJson(path: string): anchor.web3.Keypair {
  const file = fs.readFileSync(path);
  return anchor.web3.Keypair.fromSecretKey(
    new Uint8Array(JSON.parse(file.toString())),
  );
}


const CLUSTER_OFFSET: number | null = 768109697; 

function getClusterAccount(): PublicKey {
  if (CLUSTER_OFFSET !== null) {
    return getClusterAccAddress(CLUSTER_OFFSET);
  } else {
    return getArciumEnv().arciumClusterPubkey;
  }
}

describe("Lending Protocol - Phase 1: Deposit & Withdraw", () => {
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

  let owner: anchor.web3.Keypair;
  
  let user2: anchor.web3.Keypair;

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

  // user2's accounts
  let user2UserAccountPda: PublicKey;
  let user2UsdcTokenAccount: PublicKey;

  // Track deposited amounts for state management
  let ownerUsdcDeposited = 0n;
  let ownerSolDeposited = 0n;
  let user2UsdcDeposited = 0n;

  // Computation definition flags (initialize only once)
  let depositCompDefInitialized = false;
  let withdrawCompDefInitialized = false;

  before(async () => {
    console.log("Setting up Phase 1 Tests: Deposit & Withdraw");

    // Load main user (user1)
    owner = readKpJson(`${os.homedir()}/.config/solana/id.json`);
    console.log("user1 (owner) public key:", owner.publicKey.toBase58());

    // Create second user (user2)
    user2 = anchor.web3.Keypair.generate();
    console.log("user2 public key:", user2.publicKey.toBase58());

    // Check user1's balance (skip airdrop on devnet - use existing funds)
    const latestBalance = await connection.getBalance(owner.publicKey);
    console.log(`user1 balance: ${latestBalance / LAMPORTS_PER_SOL} SOL`);
    
    if (latestBalance < 0.5 * LAMPORTS_PER_SOL) {
      throw new Error("user1 needs at least 0.5 SOL on devnet. Please fund the wallet.");
    }

    // Fund user2 using transfer from user1 (devnet airdrops are rate-limited)
    const user2FundAmount = 0.1 * LAMPORTS_PER_SOL;
    const transferTx = new anchor.web3.Transaction().add(
      SystemProgram.transfer({
        fromPubkey: owner.publicKey,
        toPubkey: user2.publicKey,
        lamports: user2FundAmount,
      })
    );
    await provider.sendAndConfirm(transferTx, [owner]);
    console.log(`Funded user2 with ${user2FundAmount / LAMPORTS_PER_SOL} SOL from user1`);

    // Create USDC mock mint
    mint = await createMint(
      connection,
      owner,
      owner.publicKey,
      owner.publicKey,
      TOKEN_DECIMALS,
    );
    console.log("USDC Mint created:", mint.toBase58());

    // Create user1's USDC token account
    const userAta = await getOrCreateAssociatedTokenAccount(
      connection,
      owner,
      mint,
      owner.publicKey,
    );
    userTokenAccount = userAta.address;

    // Create user2's USDC token account
    const user2UsdcAta = await getOrCreateAssociatedTokenAccount(
      connection,
      owner, // user1 pays for creation
      mint,
      user2.publicKey,
    );
    user2UsdcTokenAccount = user2UsdcAta.address;

    // Mint USDC to both users
    await mintTo(connection, owner, mint, userTokenAccount, owner, 10_000_000); // 10 USDC to user1
    await mintTo(connection, owner, mint, user2UsdcTokenAccount, owner, 5_000_000); // 5 USDC to user2
    console.log("Minted USDC to user1 (10) and user2 (5)");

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
    user2UserAccountPda = PublicKey.findProgramAddressSync(
      [user2.publicKey.toBuffer()],
      program.programId,
    )[0];

    // Get user1's wrapped SOL token account address
    ownerSolTokenAccount = await getAssociatedTokenAddress(
      NATIVE_MINT,
      owner.publicKey,
    );

    console.log("\nSetup complete");
    console.log("USDC Bank PDA:", bankPda.toBase58());
    console.log("SOL Bank PDA:", solBankPda.toBase58());
    console.log("user1 User PDA:", userAccountPda.toBase58());
    console.log("user2 User PDA:", user2UserAccountPda.toBase58());
  });
  // SECTION 1: Initialize Banks and User Accounts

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
      console.log("USDC Bank initialized");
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
      console.log("SOL Bank initialized");
    });

    it("1.3 Initialize user1's User Account", async () => {
      const userSig = await program.methods
        .processInitUser(mint)
        .accountsPartial({
          signer: owner.publicKey,
          userAccount: userAccountPda,
          systemProgram: SystemProgram.programId,
        })
        .signers([owner])
        .rpc({ commitment: "confirmed" });
      console.log("Init user1 user account signature:", userSig);

      const userAccount = await program.account.user.fetch(userAccountPda);
      expect(userAccount.owner.toBase58()).to.equal(owner.publicKey.toBase58());
      expect(userAccount.depositedUsdc.every((byte: number) => byte === 0)).to.be.true;
      expect(userAccount.depositedSol.every((byte: number) => byte === 0)).to.be.true;
      initialUserLastUpdated = BigInt(userAccount.lastUpdated.toString());
      console.log("user1's User Account initialized");
    });

    it("1.4 Initialize user2's User Account", async () => {
      const userSig = await program.methods
        .processInitUser(mint)
        .accountsPartial({
          signer: user2.publicKey,
          userAccount: user2UserAccountPda,
          systemProgram: SystemProgram.programId,
        })
        .signers([user2])
        .rpc({ commitment: "confirmed" });
      console.log("Init user2 user account signature:", userSig);

      const userAccount = await program.account.user.fetch(user2UserAccountPda);
      expect(userAccount.owner.toBase58()).to.equal(user2.publicKey.toBase58());
      console.log("user2's User Account initialized");
    });

    it("1.5 Initialize Deposit Computation Definition", async () => {
      const initSig = await initDepositCompDef(program, owner, false, false);
      console.log("Deposit comp def initialized:", initSig);
      depositCompDefInitialized = true;
    });

    it("1.6 Initialize Withdraw Computation Definition", async () => {
      const initSig = await initWithdrawCompDef(program, owner, false, false);
      console.log("Withdraw comp def initialized:", initSig);
      withdrawCompDefInitialized = true;
    });
  });

  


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
