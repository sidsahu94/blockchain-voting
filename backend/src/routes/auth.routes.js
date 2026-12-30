// backend/src/routes/auth.routes.js
import express from 'express';
import jwt from 'jsonwebtoken';
import { AuthController } from '../controllers/auth.controller.js';
import { requireAuth } from '../middleware/auth.middleware.js';
import { authLimiter } from '../config/security.js';
import { pool } from '../config/database.js';
import { env } from '../config/env.js';

const router = express.Router();

router.post('/register', authLimiter, AuthController.register);

router.post('/login', authLimiter, AuthController.login);

router.post('/logout', requireAuth, AuthController.logout);

router.get('/session', async (req, res) => {
  let token = req.cookies?.sc_session;
  if (!token && req.headers.authorization && req.headers.authorization.startsWith('Bearer ')) {
    token = req.headers.authorization.split(' ')[1];
  }
  if (!token) {
    return res.status(200).json({ authenticated: false, user: null });
  }
  try {
    const decoded = jwt.verify(token, env.JWT_SECRET);
    const { rows } = await pool.query(
      'SELECT id, role, full_name, email, profile_picture, security_stamp FROM users WHERE id = $1',
      [decoded.id]
    );
    if (!rows[0] || rows[0].security_stamp !== decoded.stamp) {
      res.clearCookie('sc_session', { httpOnly: true, secure: env.NODE_ENV === 'production', sameSite: 'strict' });
      return res.status(200).json({ authenticated: false, user: null });
    }
    return res.status(200).json({
      authenticated: true,
      user: {
        id: rows[0].id,
        name: rows[0].full_name,
        email: rows[0].email,
        role: rows[0].role,
        photo: rows[0].profile_picture,
        stamp: rows[0].security_stamp
      }
    });
  } catch {
    res.clearCookie('sc_session', { httpOnly: true, secure: env.NODE_ENV === 'production', sameSite: 'strict' });
    return res.status(200).json({ authenticated: false, user: null });
  }
});

router.post('/login-check', requireAuth, (req, res) => {
  res.json({
    user: {
      id: req.user.id,
      name: req.user.name,
      role: req.user.role,
      photo: req.user.photo,
      stamp: req.user.stamp
    }
  });
});

export default router;
