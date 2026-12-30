// backend/src/routes/metrics.routes.js
import express from 'express';
import promBundle from 'express-prom-bundle';
import { requireAuth } from '../middleware/auth.middleware.js';
import { requireRole } from '../middleware/role.middleware.js';

const router = express.Router();

const metricsMiddleware = promBundle({
  includeMethod: true,
  includePath: true,
  promClient: {
    collectDefaultMetrics: {
    }
  }
});

// 🛠️ FIX: Do not expose infrastructure telemetry to the public internet.
// Require cryptographic Admin authentication to view Prometheus metrics.
router.use(requireAuth, requireRole(['admin']), metricsMiddleware);

router.get('/', (req, res) => {
  res.send('Metrics operational. Access restricted to authorized network administrators.');
});

export default router;