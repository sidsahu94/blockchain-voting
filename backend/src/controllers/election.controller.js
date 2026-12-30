// backend/src/controllers/election.controller.js
import { pool } from '../config/database.js';
import { v4 as uuidv4 } from 'uuid';
import secrets from 'secrets.js-grempe';
import { HomomorphicEngine } from '../core/homomorphic.engine.js';

export const ElectionController = {
  async create(req, res, next) {
    const { title, type = 'STANDARD', candidates } = req.body;

    if (!title || typeof title !== 'string' || title.length > 255) {
      return res.status(400).json({ error: 'Invalid or missing election title.' });
    }

    if (!['STANDARD', 'RECALL'].includes(type)) {
      return res.status(400).json({ error: 'Invalid directive type. Must be STANDARD or RECALL.' });
    }

    if (!candidates || !Array.isArray(candidates) || candidates.length === 0 || candidates.length > 100) {
      return res.status(400).json({ error: 'Invalid election payload. Provide between 1 and 100 candidates.' });
    }

    const sanitizePhoto = (raw) => {
      if (!raw || typeof raw !== 'string') return '';
      const trimmed = raw.trim().substring(0, 500);
      if (/^data:image\/(png|jpeg|jpg|webp);base64,[A-Za-z0-9+/=]+$/.test(trimmed)) return trimmed;
      try {
        const u = new URL(trimmed);
        return (u.protocol === 'https:' || u.protocol === 'http:') ? trimmed : '';
      } catch {
        return '';
      }
    };

    // Sanitize candidate payload to prevent stored XSS, unsafe URL schemes, or JSON bloat
    const sanitizedCandidates = candidates
      .filter((c) => c && String(c.name || '').trim().length > 0)
      .map((c) => ({
        id: String(c.id || uuidv4()).trim().substring(0, 50),
        name: String(c.name).trim().substring(0, 100),
        role: String(c.role || c.position || '').trim().substring(0, 100),
        desc: String(c.desc || c.experience || '').trim().substring(0, 500),
        photo: sanitizePhoto(c.photo)
      }));

    if (sanitizedCandidates.length === 0) {
      return res.status(400).json({ error: 'At least one candidate with a valid name is required.' });
    }

    try {
      const electionId = uuidv4();

      // Generate Paillier key pair for homomorphic aggregation
      const { publicKey, privateKey } = HomomorphicEngine.generateKeyPair();

      // Split master private key into 5 Shamir fragments (threshold 3 of 5)
      const privateKeyJson = JSON.stringify(privateKey);
      const privateKeyHex = Buffer.from(privateKeyJson, 'utf8').toString('hex');
      const trusteeShards = secrets.share(privateKeyHex, 5, 3);

      await pool.query(
        `INSERT INTO elections (id, title, election_type, candidates, homomorphic_pub_key)
         VALUES ($1, $2, $3, $4, $5)`,
        [
          electionId,
          title,
          type,
          JSON.stringify(sanitizedCandidates),
          JSON.stringify(publicKey)
        ]
      );

      res.status(201).json({ 
        message: 'Smart election deployed successfully with threshold homomorphic encryption.',
        electionId,
        trusteeShards, // 5 shards (any 3 reconstruct the master private key for final decryption)
        homomorphicPubKey: publicKey
      });
    } catch (err) {
      next(err);
    }
  },

  async list(req, res, next) {
    try {
      const { rows } = await pool.query(
        `SELECT id, title, election_type, candidates, status, final_tally, homomorphic_pub_key, created_at 
         FROM elections 
         ORDER BY created_at DESC`
      );
      res.json(rows);
    } catch (err) {
      next(err);
    }
  },

  async close(req, res, next) {
    const { electionId } = req.params;

    try {
      const { rowCount } = await pool.query(
        `UPDATE elections SET status = 'CLOSED'
         WHERE id = $1 AND status = 'ACTIVE'`,
        [electionId]
      );

      if (rowCount === 0) {
        return res.status(400).json({ error: 'Election not found or already closed.' });
      }

      res.json({ message: 'Election closed. Ready for PBFT finality and Decryption Ceremony.' });
    } catch (err) {
      next(err);
    }
  }
};