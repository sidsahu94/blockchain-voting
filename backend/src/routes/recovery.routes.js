// backend/src/routes/recovery.routes.js
import express from 'express';
import { RecoveryController } from '../controllers/recovery.controller.js';
import { requireAuth } from '../middleware/auth.middleware.js';

const router = express.Router();

router.post('/store-fragment', requireAuth, RecoveryController.storeFragment);
router.get('/fragments', requireAuth, RecoveryController.getFragments);
router.get('/assigned-fragments', requireAuth, RecoveryController.getAssignedFragments);

export default router;
