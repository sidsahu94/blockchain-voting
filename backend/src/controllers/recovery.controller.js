// backend/src/controllers/recovery.controller.js
import { pool } from '../config/database.js';
import { v4 as uuidv4 } from 'uuid';

/**
 * Social Recovery Controller
 * Stores encrypted key fragments (server cannot read contents)
 */

export const RecoveryController = {

  async storeFragment(req, res, next) {
    const { guardianId, encryptedFragment } = req.body;
    
    // 🛠️ FIX: Ensure voterId is pulled from the authenticated session, not the user's request body
    const voterId = req.user.id; 

    // 🛠️ FIX: Strict payload validation to prevent DB exhaustion and garbage data
    if (!guardianId || typeof guardianId !== 'string' || !guardianId.trim() || guardianId.length > 255) {
        return res.status(400).json({ error: 'Invalid Guardian ID.' });
    }

    const normalizedGuardianId = guardianId.includes('@')
      ? guardianId.trim().toLowerCase()
      : guardianId.trim();

    if (!encryptedFragment || typeof encryptedFragment !== 'string') {
        return res.status(400).json({ error: 'Encrypted fragment is required.' });
    }

    // Limit fragment size to 2KB to prevent PostgreSQL bloat
    if (encryptedFragment.length > 2048) {
        return res.status(413).json({ error: 'Payload Too Large: Fragment exceeds maximum cryptographic length.' });
    }

    // Ensure it's a valid Base64 or Hex string (basic regex check)
    if (!/^[a-zA-Z0-9+/=]+$/.test(encryptedFragment) && !/^[a-fA-F0-9]+$/.test(encryptedFragment)) {
        return res.status(400).json({ error: 'Fragment payload must be a valid hex or base64 encoded string.' });
    }

    try {
      // 🛠️ FIX: Prevent users from storing an infinite number of fragments for the same guardian
      const { rows: existing } = await pool.query(
        `SELECT id FROM key_fragments WHERE voter_id = $1 AND guardian_id = $2`,
        [voterId, normalizedGuardianId]
      );

      if (existing.length > 0) {
        // Update existing fragment instead of blindly inserting a new row
        await pool.query(
          `UPDATE key_fragments SET fragment_data = $1 WHERE id = $2`,
          [encryptedFragment, existing[0].id]
        );
      } else {
        // Insert new fragment
        await pool.query(
          `INSERT INTO key_fragments (id, guardian_id, voter_id, fragment_data)
           VALUES ($1, $2, $3, $4)`,
          [
            uuidv4(),
            normalizedGuardianId,
            voterId,
            encryptedFragment
          ]
        );
      }

      res.json({
        status: 'success',
        message: 'Cryptographic fragment safely anchored with Guardian.'
      });

    } catch (err) {
      next(err);
    }
  },

  async getFragments(req, res, next) {
    try {
      const voterId = req.user.id;
      const { rows } = await pool.query(
        `SELECT id, guardian_id, fragment_data, created_at
         FROM key_fragments
         WHERE voter_id = $1
         ORDER BY created_at DESC`,
        [voterId]
      );

      res.json({
        status: 'success',
        fragments: rows
      });
    } catch (err) {
      next(err);
    }
  },

  async getAssignedFragments(req, res, next) {
    try {
      const identifier = String(req.user.id);
      const email = req.user.email ? String(req.user.email).trim().toLowerCase() : null;
      const { rows } = await pool.query(
        `SELECT kf.id, kf.guardian_id, kf.voter_id, kf.fragment_data, kf.created_at, u.full_name as voter_name, u.email as voter_email
         FROM key_fragments kf
         JOIN users u ON kf.voter_id = u.id
         WHERE kf.guardian_id = $1 OR ($2::text IS NOT NULL AND LOWER(kf.guardian_id) = $2)
         ORDER BY kf.created_at DESC`,
        [identifier, email]
      );

      res.json({
        status: 'success',
        assignedFragments: rows
      });
    } catch (err) {
      next(err);
    }
  }

};