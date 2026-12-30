// backend/src/routes/review.routes.js
import express from 'express';
import { ReviewController } from '../controllers/review.controller.js';
import { requireAuth } from '../middleware/auth.middleware.js';
import { requireRole } from '../middleware/role.middleware.js';
import { validateUuidParam } from '../middleware/validate.middleware.js';

const router = express.Router();

router.post('/', requireAuth, ReviewController.submitReview);
router.get('/:candidateName', requireAuth, ReviewController.getReviewsByCandidate);
router.patch('/:reviewId/verify', requireAuth, requireRole(['admin']), validateUuidParam('reviewId'), ReviewController.verifyReview);

export default router;
