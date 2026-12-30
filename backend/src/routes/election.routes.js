// backend/src/routes/election.routes.js
import express from 'express';
import { ElectionController } from '../controllers/election.controller.js';
import { requireAuth } from '../middleware/auth.middleware.js';
import { requireRole } from '../middleware/role.middleware.js';
import { validateUuidParam } from '../middleware/validate.middleware.js';

const router = express.Router();

router.post(
  '/',
  requireAuth,
  requireRole(['admin']),
  ElectionController.create
);

router.get(
  '/',
  requireAuth,
  ElectionController.list
);

router.patch(
  '/:electionId/close',
  requireAuth,
  requireRole(['admin']),
  validateUuidParam('electionId'),
  ElectionController.close
);

export default router;
