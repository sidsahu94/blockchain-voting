// backend/src/routes/family.routes.js
import express from 'express';
import { FamilyController } from '../controllers/family.controller.js';
import { requireAuth } from '../middleware/auth.middleware.js';
import { ocrLimiter } from '../config/security.js';

const router = express.Router();

router.post('/invite', requireAuth, FamilyController.generateInvite);
router.get('/members', requireAuth, FamilyController.getFamilyMembers);
router.post(
  '/verify-document',
  ocrLimiter,
  express.json({ limit: '10mb' }),
  FamilyController.verifyFamilyDocument
);

export default router;