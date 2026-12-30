// backend/src/routes/vote.routes.js
import express from 'express';
import { VoteController } from '../controllers/vote.controller.js';
import { requireAuth } from '../middleware/auth.middleware.js';
import { validateSchema } from '../middleware/validate.middleware.js';
import { castVoteSchema } from '../schemas/vote.schema.js';
import { strictZkLimiter } from '../config/security.js';

const router = express.Router();

// Protected by: Auth -> Distributed Rate Limit -> Schema Validation -> Controller
router.post('/cast', requireAuth, strictZkLimiter, validateSchema(castVoteSchema), VoteController.cast);

// Publicly verifiable inclusion status via zero-knowledge nullifier (never leaks candidate or voter identity)
router.get('/verify/:nullifierHash', VoteController.verifyReceipt);

export default router;
