// backend/src/routes/tally.routes.js
import express from 'express';
import { TallyController } from '../controllers/tally.controller.js';
import { requireAuth } from '../middleware/auth.middleware.js';
import { requireRole } from '../middleware/role.middleware.js';
import { validateUuidParam } from '../middleware/validate.middleware.js';

const router = express.Router();

router.get('/:electionId', requireAuth, validateUuidParam('electionId'), TallyController.computeEncryptedTally);

router.post(
  '/:electionId/execute-ceremony',
  requireAuth,
  requireRole(['admin']),
  validateUuidParam('electionId'),
  TallyController.executeDecryptionCeremony
);

export default router;
