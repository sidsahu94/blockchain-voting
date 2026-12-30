// backend/src/controllers/admin.controller.js
import { pool } from '../config/database.js';
import { Block } from '../core/blockchain.js';
import { PBFTService } from '../services/pbft.service.js';

export const AdminController = {
  async forceMine(req, res, next) {
    let client;
    try {
      client = await pool.connect();
      await client.query('BEGIN');

      // 🛠️ FIX: Pull directly from PostgreSQL securely, bypassing the nuked Redis Queue
      const { rows: pendingVotes } = await client.query(
        "SELECT * FROM votes WHERE status = 'PENDING' FOR UPDATE SKIP LOCKED LIMIT 500"
      );

      if (pendingVotes.length === 0) {
        await client.query('ROLLBACK');
        return res.status(400).json({ error: 'No pending votes in the cryptographic ledger.' });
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

      res.status(200).json({
        message: 'PBFT Consensus forcefully initiated by administrator.',
        proposedBlockIndex: index,
        transactionsIncluded: pendingVotes.length
      });

    } catch (err) {
      if (client) await client.query('ROLLBACK');
      next(err);
    } finally {
      if (client) client.release();
    }
  }
};