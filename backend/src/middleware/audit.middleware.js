// backend/src/middleware/audit.middleware.js
import { pool } from '../config/database.js';
import { v4 as uuidv4 } from 'uuid';

export const auditLogger = (eventType) => {
  return async (req, res, next) => {
    try {
      await pool.query(
        `INSERT INTO audit_logs
         (id, user_id, event_type, ip_address, user_agent)
         VALUES ($1, $2, $3, $4, $5)`,
        [
          uuidv4(),
          req.user?.id || null,
          eventType,
          req.ip,
          req.headers['user-agent']
        ]
      );
    } catch (err) {
      console.error(`Audit log write failed (${eventType}):`, err.message);
    }

    next();
  };
};