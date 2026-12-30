// backend/src/controllers/auth.controller.js
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import crypto from 'crypto';
import { pool } from '../config/database.js';
import { env } from '../config/env.js';
import { v4 as uuidv4 } from 'uuid';

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
// Precomputed bcrypt hash for constant-time unknown-user login mitigation
const DUMMY_PASSWORD_HASH = '$2a$12$C6UzMDM.H6dfI/f/IKcEeO7u7gQ2H0j2Q8S0iS3rC0v8b5d2K6G9y';

export const timingSafeMatchSecret = (candidate, expected) => {
  if (!expected || typeof candidate !== 'string' || typeof expected !== 'string') return false;
  const a = crypto.createHash('sha256').update(candidate.trim()).digest();
  const b = crypto.createHash('sha256').update(expected).digest();
  return crypto.timingSafeEqual(a, b);
};

export const isSafeImageUrl = (value) => {
  if (!value) return true;
  if (typeof value !== 'string' || value.length > 500_000) return false;
  if (/^data:image\/(png|jpeg|jpg|webp);base64,[A-Za-z0-9+/=]+$/.test(value)) return true;
  try {
    const u = new URL(value);
    return u.protocol === 'https:' || u.protocol === 'http:';
  } catch {
    return false;
  }
};

const writeAuditLog = async (userId, eventType, req) => {
  try {
    await pool.query(
      `INSERT INTO audit_logs (id, user_id, event_type, ip_address, user_agent)
       VALUES ($1, $2, $3, $4, $5)`,
      [uuidv4(), userId || null, eventType, req.ip || null, req.headers?.['user-agent'] || null]
    );
  } catch (err) {
    console.error(`Auth audit log warning (${eventType}):`, err.message);
  }
};

export const AuthController = {
  async register(req, res, next) {
    const { full_name, email, password, public_key, photoUrl, adminCode, inviteToken } = req.body;

    if (!full_name || typeof full_name !== 'string' || full_name.trim().length < 2 || full_name.trim().length > 120) {
      return res.status(400).json({ error: 'Full legal name must be between 2 and 120 characters.' });
    }

    if (!email || typeof email !== 'string' || email.trim().length > 254 || !EMAIL_REGEX.test(email.trim())) {
      return res.status(400).json({ error: 'Valid email address is required.' });
    }

    if (!password || typeof password !== 'string' || password.length < 8 || password.length > 128) {
      return res.status(400).json({ error: 'Password must be between 8 and 128 characters long.' });
    }

    if (!public_key || typeof public_key !== 'string' || public_key.length > 4096) {
      return res.status(400).json({ error: 'Valid cryptographic public key is required (max 4096 bytes).' });
    }

    if (photoUrl && !isSafeImageUrl(photoUrl)) {
      return res.status(400).json({ error: 'Invalid profile image URL or unsupported image format.' });
    }

    let client;

    try {
      client = await pool.connect();
      await client.query('BEGIN');

      const hashed = await bcrypt.hash(password, 12);
      const role = timingSafeMatchSecret(adminCode, env.ADMIN_SECRET_CODE) ? 'admin' : 'voter';
      
      let sponsorId = null;
      let tokenHash = null;

      if (inviteToken) {
        try {
          const decoded = jwt.verify(inviteToken, env.JWT_SECRET);
          sponsorId = decoded.sponsor_id;
          
          tokenHash = crypto.createHash('sha256').update(inviteToken).digest('hex');
          
          const { rows: consumed } = await client.query(
            'SELECT token_hash FROM consumed_tokens WHERE token_hash = $1',
            [tokenHash]
          );

          if (consumed.length > 0) {
            throw new Error('Invite token has already been consumed.');
          }
        } catch (tokenErr) {
          await client.query('ROLLBACK');
          return res.status(400).json({ error: 'Cryptographic family invite token is invalid, expired, or already consumed.' });
        }
      }

      const userId = uuidv4();
      await client.query(
        `INSERT INTO users (id, full_name, email, password_hash, public_key, profile_picture, role, sponsor_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
        [userId, full_name.trim(), email.trim().toLowerCase(), hashed, public_key, photoUrl || null, role, sponsorId]
      );

      if (tokenHash) {
        await client.query(
          'INSERT INTO consumed_tokens (token_hash) VALUES ($1)',
          [tokenHash]
        );
      }

      await client.query('COMMIT');
      await writeAuditLog(userId, role === 'admin' ? 'ADMIN_REGISTER' : 'USER_REGISTER', req);
      res.status(201).json({ 
        message: 'Identity registered successfully in the cryptographic ledger.', 
        role,
        id: userId 
      });

    } catch (err) {
      if (client) await client.query('ROLLBACK');
      if (err.code === '23505') {
        return res.status(409).json({ error: 'Unable to complete registration with the provided identifier.' });
      }
      next(err);
    } finally {
      if (client) client.release();
    }
  },

  async login(req, res, next) {
    const { email, password } = req.body;

    if (!email || typeof email !== 'string' || !password || typeof password !== 'string' || password.length > 128) {
      return res.status(400).json({ error: 'Valid email and password are required.' });
    }

    try {
      const { rows } = await pool.query(
        `SELECT id, role, password_hash, security_stamp, full_name, profile_picture
         FROM users WHERE email = $1`,
        [email.trim().toLowerCase()]
      );

      if (!rows[0]) {
        await bcrypt.compare(password, DUMMY_PASSWORD_HASH);
        return res.status(401).json({ error: 'Invalid credentials.' });
      }

      const valid = await bcrypt.compare(password, rows[0].password_hash);
      if (!valid) {
        await writeAuditLog(rows[0].id, 'LOGIN_FAILED', req);
        return res.status(401).json({ error: 'Invalid credentials.' });
      }

      // Payload contains the `stamp` for instant revocation checks
      const token = jwt.sign(
        {
          id: rows[0].id,
          role: rows[0].role,
          stamp: rows[0].security_stamp,
          name: rows[0].full_name,
          photo: rows[0].profile_picture
        },
        env.JWT_SECRET,
        { expiresIn: '8h' }
      );

      res.cookie('sc_session', token, {
        httpOnly: true,
        secure: env.NODE_ENV === 'production',
        sameSite: 'strict',
        maxAge: 8 * 60 * 60 * 1000 // 8 hours
      });

      await writeAuditLog(rows[0].id, 'LOGIN_SUCCESS', req);

      res.json({
        message: 'Authenticated',
        token, // Also return in body for header-based API clients
        id: rows[0].id,
        role: rows[0].role,
        name: rows[0].full_name,
        photo: rows[0].profile_picture,
        stamp: rows[0].security_stamp
      });

    } catch (err) {
      next(err);
    }
  },

  async logout(req, res) {
    await writeAuditLog(req.user?.id, 'LOGOUT', req);
    res.clearCookie('sc_session', {
      httpOnly: true,
      secure: env.NODE_ENV === 'production',
      sameSite: 'strict'
    });
    res.json({ message: 'Session terminated.' });
  }
};