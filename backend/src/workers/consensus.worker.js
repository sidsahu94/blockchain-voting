// backend/src/workers/consensus.worker.js
// 🛠️ FIX: New dedicated entry point for the consensus engine to avoid PM2 cluster fragmentation.
import { initDatabase } from '../config/database.js';
import { PBFTService } from '../services/pbft.service.js';
import { startMiner } from './miner.worker.js';

(async () => {
  try {
    console.log('🔄 Initializing SecureChain Consensus Engine...');
    await initDatabase(); // Ensure DB is ready
    
    // 1. Subscribe to Redis PubSub for PBFT events
    PBFTService.start();
    
    // 2. Start the Postgres polling loop to aggregate PENDING votes
    startMiner();

    console.log(`
======================================================
⛏️  SECURECHAIN CONSENSUS & MINING WORKER ACTIVE
🔒 Singleton Process - Safe from Split-Brain
======================================================
    `);
  } catch (error) {
    console.error('❌ Fatal Consensus Worker Error:', error.message);
    process.exit(1);
  }
})();