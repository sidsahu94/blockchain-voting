// backend/src/middleware/role.middleware.js
import { pool } from '../config/database.js';

export const requireRole = (allowedRoles = []) => {
  return async (req, res, next) => {
    if (!req.user || !req.user.id) {
      return res.status(401).json({ error: 'Authentication required for role verification.' });
    }

    try {
      const { rows } = await pool.query(
        'SELECT role FROM users WHERE id = $1',
        [req.user.id]
      );

      if (!rows[0]) {
        return res.status(403).json({ error: 'User identity not found in network ledger.' });
      }

      if (!allowedRoles.includes(rows[0].role)) {
        return res.status(403).json({ error: 'Insufficient cryptographic clearance level.' });
      }

      req.user.role = rows[0].role;
      next();
    } catch (err) {
      next(err);
    }
  };
};