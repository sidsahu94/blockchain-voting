// backend/src/workers/miner.worker.js
import { pool } from '../config/database.js';
import { Block } from '../core/blockchain.js';
import { PBFTService } from '../services/pbft.service.js';

let isMiningTick = false;

export async function startMiner() {
  console.log('PBFT Aggregator Worker Started');

  // Interval checks PostgreSQL directly for PENDING votes
  setInterval(async () => {
    if (isMiningTick) return;
    isMiningTick = true;

    let client;
    try {
      client = await pool.connect();
      await client.query('BEGIN');

      // Read directly from DB with row locking instead of empty Redis queue
      const { rows: pendingVotes } = await client.query(
        "SELECT * FROM votes WHERE status = 'PENDING' ORDER BY created_at ASC FOR UPDATE SKIP LOCKED LIMIT 100"
      );

      if (pendingVotes.length === 0) {
        await client.query('ROLLBACK');
        return;
      }

      const { rows: blockRows } = await client.query(
        'SELECT index, hash FROM blocks ORDER BY index DESC LIMIT 1'
      );

      const lastBlock = blockRows[0];
      const index = lastBlock ? lastBlock.index + 1 : 0;
      const previousHash = lastBlock ? lastBlock.hash : '0';

      const block = new Block(index, previousHash, pendingVotes);

      await PBFTService.proposeBlock(block);
      await client.query('COMMIT');

    } catch (error) {
      if (client) await client.query('ROLLBACK');
      console.error('Miner Worker Error:', error.message);
    } finally {
      if (client) client.release();
      isMiningTick = false;
    }
  }, 5000); 
}