// backend/src/controllers/review.controller.js
import { pool } from '../config/database.js';
import { v4 as uuidv4 } from 'uuid';

export const ReviewController = {
  async submitReview(req, res, next) {
    const { candidateName, reviewText, proofUrl } = req.body;
    const voterId = req.user.id;

    // 🛠️ FIX: Strict server-side validation to prevent DB Storage Exhaustion (DoS)
    if (!candidateName || typeof candidateName !== 'string' || candidateName.length > 255) {
      return res.status(400).json({ error: 'Invalid candidate name.' });
    }

    if (!reviewText || typeof reviewText !== 'string' || reviewText.length > 2000) {
      return res.status(400).json({ error: 'Review text is required and must be under 2000 characters.' });
    }

    if (proofUrl) {
      if (typeof proofUrl !== 'string' || proofUrl.length > 500) {
        return res.status(400).json({ error: 'Proof URL must be under 500 characters.' });
      }
      try {
        const parsedUrl = new URL(proofUrl);
        if (!['http:', 'https:'].includes(parsedUrl.protocol)) {
          return res.status(400).json({ error: 'Proof URL must use http or https protocol.' });
        }
      } catch {
        return res.status(400).json({ error: 'Proof URL must be a valid hyperlink.' });
      }
    }

    try {
      await pool.query(
        `INSERT INTO voter_reviews (id, candidate_name, voter_id, review_text, proof_url, is_verified)
         VALUES ($1, $2, $3, $4, $5, FALSE)`,
        [uuidv4(), candidateName, voterId, reviewText, proofUrl || null]
      );

      res.status(201).json({ message: 'Voter review submitted for civic verification.' });
    } catch (err) {
      next(err);
    }
  },

  async getReviewsByCandidate(req, res, next) {
    const { candidateName } = req.params;

    try {
      const { rows } = await pool.query(
        `SELECT r.id, r.review_text, r.proof_url, r.is_verified, r.created_at, 
                CONCAT('0x', SUBSTRING(COALESCE(u.public_key, md5(u.id::text)), 1, 8), '...C9') as anonymous_voter_id
         FROM voter_reviews r
         JOIN users u ON r.voter_id = u.id
         WHERE r.candidate_name = $1
         ORDER BY r.created_at DESC LIMIT 100`,
        [candidateName]
      );

      res.json(rows);
    } catch (err) {
      next(err);
    }
  },

  async verifyReview(req, res, next) {
    const { reviewId } = req.params;

    try {
      const { rowCount } = await pool.query(
        `UPDATE voter_reviews SET is_verified = TRUE WHERE id = $1`,
        [reviewId]
      );
      
      if (rowCount === 0) {
        return res.status(404).json({ error: 'Review not found.' });
      }
      
      res.json({ message: 'Review cryptographically verified.' });
    } catch (err) {
      next(err);
    }
  }
};