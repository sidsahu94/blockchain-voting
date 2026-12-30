// backend/src/routes/system.routes.js
import express from 'express';
import { pool } from '../config/database.js';
import { requireAuth } from '../middleware/auth.middleware.js';
import { MerkleService } from '../services/merkle.service.js';

const router = express.Router();

router.get('/health', (req, res) => {
  res.status(200).json({ status: 'OK', message: 'System Operational' });
});

router.get('/readiness', async (req, res) => {
  try {
    await pool.query('SELECT 1');
    return res.status(200).json({ status: 'READY', database: 'connected' });
  } catch {
    return res.status(503).json({ status: 'DEGRADED', database: 'unreachable' });
  }
});

router.get('/ledger-summary', async (req, res) => {
  try {
    const [blockRes, elecRes, votesRes] = await Promise.all([
      pool.query('SELECT index, merkle_root, hash, timestamp FROM blocks ORDER BY index DESC LIMIT 1'),
      pool.query("SELECT COUNT(*)::int AS active_count FROM elections WHERE status = 'ACTIVE'"),
      pool.query(
        `SELECT
           COUNT(*) FILTER (WHERE status = 'MINED')::int AS mined_votes,
           COUNT(*) FILTER (WHERE status = 'PENDING')::int AS pending_votes
         FROM votes`
      )
    ]);

    const latest = blockRes.rows[0] || null;
    return res.status(200).json({
      database: 'connected',
      blockHeight: latest ? latest.index + 1 : 0,
      latestBlock: latest
        ? {
            index: latest.index,
            merkleRoot: latest.merkle_root,
            hash: latest.hash,
            timestamp: Number(latest.timestamp)
          }
        : null,
      activeElections: elecRes.rows[0]?.active_count ?? 0,
      minedVotes: votesRes.rows[0]?.mined_votes ?? 0,
      pendingVotes: votesRes.rows[0]?.pending_votes ?? 0
    });
  } catch {
    return res.status(200).json({
      database: 'unreachable',
      blockHeight: null,
      latestBlock: null,
      activeElections: null,
      minedVotes: null,
      pendingVotes: null
    });
  }
});

router.get('/blocks', async (req, res) => {
  const rawLimit = Number(req.query.limit);
  const limit = Number.isInteger(rawLimit) && rawLimit > 0 && rawLimit <= 50 ? rawLimit : 12;
  try {
    const { rows } = await pool.query(
      `SELECT
         b.index,
         b.timestamp,
         b.merkle_root,
         b.previous_hash,
         b.hash,
         b.nonce,
         COALESCE(v.tx_count, 0)::int AS tx_count
       FROM blocks b
       LEFT JOIN (
         SELECT block_index, COUNT(*) AS tx_count
         FROM votes
         WHERE status = 'MINED'
         GROUP BY block_index
       ) v ON v.block_index = b.index
       ORDER BY b.index DESC
       LIMIT $1`,
      [limit]
    );

    return res.status(200).json({
      database: 'connected',
      blocks: rows.map((b) => ({
        index: b.index,
        timestamp: Number(b.timestamp),
        merkleRoot: b.merkle_root,
        previousHash: b.previous_hash,
        hash: b.hash,
        nonce: b.nonce,
        txCount: b.tx_count
      }))
    });
  } catch {
    return res.status(200).json({
      database: 'unreachable',
      blocks: []
    });
  }
});

router.get('/merkle-proof', requireAuth, async (req, res, next) => {
  try {
    const { rows } = await pool.query('SELECT public_key FROM users WHERE id = $1', [req.user.id]);
    
    if (!rows[0]) {
      return res.status(404).json({ error: 'User public key not found in cryptographic ledger.' });
    }
    
    const proofData = await MerkleService.getMerkleProof(rows[0].public_key);
    
    // 🛠️ FIX: Include the public_key in the response so the frontend ZKP engine can map it
    res.json({
        ...proofData,
        publicKey: rows[0].public_key
    });
  } catch (err) {
    next(err);
  }
});

export default router;