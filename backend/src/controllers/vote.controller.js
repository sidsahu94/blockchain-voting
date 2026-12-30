// backend/src/controllers/vote.controller.js
import { getChannel, VOTE_QUEUE } from '../config/rabbitmq.js';
import { pool } from '../config/database.js';
import { env } from '../config/env.js';
import { ZKPService } from '../services/zkp.service.js';

export const VoteController = {
  async cast(req, res, _next) {
    const { electionId, candidate, proof, publicSignals } = req.body;
    const nullifierHash = publicSignals?.[0];

    try {
      const { rows: electionRows } = await pool.query(
        'SELECT status, election_type, candidates FROM elections WHERE id = $1',
        [electionId]
      );

      if (!electionRows[0]) {
        return res.status(404).json({ error: 'Directive not found.' });
      }

      if (electionRows[0].status !== 'ACTIVE') {
        return res.status(400).json({ error: 'Directive is closed and no longer accepts ballots.' });
      }

      const rawCandidates = typeof electionRows[0].candidates === 'string'
        ? JSON.parse(electionRows[0].candidates)
        : (electionRows[0].candidates || []);

      const allowedCandidates = new Set(
        rawCandidates.map((c) => (typeof c === 'string' ? c : c?.name)).filter(Boolean)
      );
      allowedCandidates.add('NOTA');
      if (electionRows[0].election_type === 'RECALL') {
        allowedCandidates.add('RECALL_YES');
        allowedCandidates.add('RECALL_NO');
      }

      if (!allowedCandidates.has(candidate)) {
        return res.status(400).json({ error: 'Selected candidate or ballot option is not valid for this directive.' });
      }

      const votePayload = {
        electionId,
        candidate,
        proof,
        publicSignals,
        timestamp: Date.now(),
        submittedBy: req.user.id
      };

      let queuedViaRabbit = false;

      // Try RabbitMQ queue if available
      try {
        const channel = getChannel();
        if (channel) {
          channel.sendToQueue(
            VOTE_QUEUE,
            Buffer.from(JSON.stringify(votePayload)),
            { persistent: true }
          );
          queuedViaRabbit = true;
        }
      } catch {
        // RabbitMQ not initialized or offline; fall through to direct processing
      }

      if (!queuedViaRabbit) {
        const isValidProof = await ZKPService.verify(proof, publicSignals);
        if (!isValidProof) {
          return res.status(400).json({ error: 'Zero-Knowledge Proof verification failed.' });
        }

        try {
          await pool.query(
            `INSERT INTO votes (election_id, candidate, signature, nullifier_hash, status)
             VALUES ($1, $2, $3, $4, 'PENDING')`,
            [electionId, candidate, JSON.stringify(proof), nullifierHash]
          );
        } catch (dbErr) {
          if (dbErr.code === '23505') {
            return res.status(400).json({ error: 'Double voting detected. Cryptographic nullifier has already been spent.' });
          }
          throw dbErr;
        }
      }

      res.status(202).json({
        message: 'Cryptographic payload verified and accepted for block mining.',
        status: queuedViaRabbit ? 'QUEUED' : 'PENDING',
        nullifierHash
      });
    } catch (err) {
      console.error('Vote cast error:', err);
      res.status(500).json({
        error: env.NODE_ENV === 'production'
          ? 'Failed to process ballot transaction.'
          : `Failed to process transaction: ${err.message || 'Network error.'}`
      });
    }
  },

  async verifyReceipt(req, res, next) {
    const { nullifierHash } = req.params;

    if (!nullifierHash || typeof nullifierHash !== 'string' || nullifierHash.length > 256) {
      return res.status(400).json({ error: 'Invalid nullifier hash parameter.' });
    }

    try {
      const { rows } = await pool.query(
        `SELECT election_id, status, block_index, created_at
         FROM votes
         WHERE nullifier_hash = $1
         LIMIT 1`,
        [nullifierHash.trim()]
      );

      if (!rows[0]) {
        return res.status(404).json({
          verified: false,
          error: 'No ledger record found for this nullifier hash.'
        });
      }

      return res.json({
        verified: true,
        nullifierHash: nullifierHash.trim(),
        electionId: rows[0].election_id,
        status: rows[0].status,
        blockIndex: rows[0].block_index,
        recordedAt: rows[0].created_at
      });
    } catch (err) {
      next(err);
    }
  }
};
