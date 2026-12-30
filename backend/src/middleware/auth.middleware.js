// backend/src/middleware/auth.middleware.js
import jwt from 'jsonwebtoken';
import { env } from '../config/env.js';
import { pool } from '../config/database.js';

export const requireAuth = async (req, res, next) => {
  let token = req.cookies?.sc_session;

  if (!token && req.headers?.authorization) {
    const authHeader = req.headers.authorization;
    if (authHeader.startsWith('Bearer ')) {
      token = authHeader.substring(7).trim();
    }
  }

  if (!token) {
    return res.status(401).json({ error: 'Cryptographic session token missing or expired.' });
  }

  try {
    const decoded = jwt.verify(token, env.JWT_SECRET);
    
    // Cross-reference the security_stamp with the live database
    const { rows } = await pool.query(
      'SELECT security_stamp, role, full_name, email, profile_picture FROM users WHERE id = $1',
      [decoded.id]
    );

    if (!rows[0] || rows[0].security_stamp !== decoded.stamp) {
      res.clearCookie('sc_session', { httpOnly: true, secure: env.NODE_ENV === 'production', sameSite: 'strict' });
      return res.status(401).json({ error: 'Session revoked. Cryptographic stamp mismatch.' });
    }

    req.user = {
      id: decoded.id,
      role: rows[0].role,
      stamp: decoded.stamp,
      email: rows[0].email,
      name: rows[0].full_name || decoded.name,
      photo: rows[0].profile_picture || decoded.photo
    };
    
    next();
  } catch (err) {
    res.clearCookie('sc_session', { httpOnly: true, secure: env.NODE_ENV === 'production', sameSite: 'strict' });
    return res.status(401).json({ error: 'Invalid or expired cryptographic session.' });
  }
};