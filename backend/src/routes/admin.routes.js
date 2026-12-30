// backend/src/routes/admin.routes.js
import express from 'express';
import { AdminController } from '../controllers/admin.controller.js';
import { AIController } from '../controllers/ai.controller.js';
import { requireAuth } from '../middleware/auth.middleware.js';
import { requireRole } from '../middleware/role.middleware.js';

const router = express.Router();

router.post(
  '/mine',
  requireAuth,
  requireRole(['admin']),
  AdminController.forceMine
);

router.post(
  '/scan-pamphlet',
  requireAuth,
  requireRole(['admin']),
  express.json({ limit: '10mb' }),
  AIController.scanPamphlet
);

export default router;