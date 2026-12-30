// backend/src/services/anchor.service.js
import { ethers } from 'ethers';
import { Cryptography } from '../core/blockchain.js';
import { env } from '../config/env.js';

const anchorAbi = [
  "function publishStateRoot(uint256 _blockIndex, string calldata _stateRoot) external"
];

export class AnchorService {
  // 🛠️ FIX: Added retry mechanism with exponential backoff for robust L1 anchoring
  static async anchorState(lastBlock, retryCount = 0) {
    if (!env.L1_RPC_URL || !env.L1_ADMIN_PRIVATE_KEY || !env.L1_CONTRACT_ADDRESS) {
      console.warn('⚠️ L1 Smart Contract Anchoring skipped. Missing environment configuration.');
      return null;
    }

    const stateRoot = Cryptography.hash(
      lastBlock.hash + lastBlock.merkleRoot
    );

    try {
      const provider = new ethers.JsonRpcProvider(env.L1_RPC_URL);
      const wallet = new ethers.Wallet(env.L1_ADMIN_PRIVATE_KEY, provider);
      const contract = new ethers.Contract(
        env.L1_CONTRACT_ADDRESS,
        anchorAbi,
        wallet
      );

      console.log(`⏳ Initiating L1 State Anchoring for Block ${lastBlock.index} (Attempt ${retryCount + 1})...`);
      
      const tx = await contract.publishStateRoot(
        lastBlock.index,
        stateRoot
      );

      await tx.wait(2); // Wait for 2 confirmations for finality

      console.log(`✅ State Root Anchored to L1 successfully. TX Hash: ${tx.hash}`);
      return stateRoot;

    } catch (error) {
      console.error(`❌ L1 Blockchain Anchoring Failed for Block ${lastBlock.index}:`, error.message);
      
      if (retryCount < 5) {
        const backoffTime = Math.pow(2, retryCount) * 5000; // 5s, 10s, 20s, 40s, 80s
        console.log(`🔄 Retrying L1 Anchor in ${backoffTime / 1000} seconds...`);
        
        setTimeout(() => {
          this.anchorState(lastBlock, retryCount + 1);
        }, backoffTime);
      } else {
        console.error(`🚨 FATAL: Failed to anchor Block ${lastBlock.index} after 5 attempts. Manual intervention required.`);
      }
    }
  }
}