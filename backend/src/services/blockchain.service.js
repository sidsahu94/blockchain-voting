// backend/src/services/blockchain.service.js
import { pool } from '../config/database.js';
import { Block } from '../core/blockchain.js';
import { AnchorService } from './anchor.service.js';

export class BlockchainService {
  static async getLastBlock() {
    const { rows } = await pool.query(
      'SELECT * FROM blocks ORDER BY index DESC LIMIT 1'
    );
    return rows[0];
  }

  static async minePendingVotes() {
    const client = await pool.connect();

    try {
      await client.query('BEGIN');

      const { rows: pendingVotes } = await client.query(
        "SELECT * FROM votes WHERE status = 'PENDING' FOR UPDATE SKIP LOCKED LIMIT 100"
      );

      if (pendingVotes.length === 0) {
        await client.query('ROLLBACK');
        return null;
      }

      const lastBlock = await this.getLastBlock();

      const newIndex = lastBlock ? lastBlock.index + 1 : 0;
      const previousHash = lastBlock ? lastBlock.hash : '0';

      const block = new Block(
        newIndex,
        previousHash,
        pendingVotes
      );

      await client.query(
        `INSERT INTO blocks (index, timestamp, merkle_root, previous_hash, hash, nonce)
         VALUES ($1, $2, $3, $4, $5, $6)`,
        [
          block.index,
          block.timestamp,
          block.merkleRoot,
          block.previousHash,
          block.hash,
          block.nonce
        ]
      );

      await client.query(
        `UPDATE votes SET status = 'MINED', block_index = $1
         WHERE id = ANY($2::uuid[])`,
        [block.index, pendingVotes.map(v => v.id)]
      );

      await client.query('COMMIT');

      // 🛠️ FIX: Fire and forget L1 Anchoring. Do NOT await and block the PBFT loop.
      AnchorService.anchorState(block).catch(err => {
        console.error(`🚨 Background L1 Anchoring Failed for Block ${block.index}:`, err.message);
      });

      return block;

    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally {
      client.release();
    }
  }
}