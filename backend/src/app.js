// backend/src/app.js
import express from 'express';
import crypto from 'crypto';
import cookieParser from 'cookie-parser';
import compression from 'compression';
import morgan from 'morgan';
import path from 'path';
import fs from 'fs';
import { fileURLToPath } from 'url';

import { applySecurityMiddleware, apiLimiter } from './config/security.js';
import { errorHandler } from './middleware/error.middleware.js';

import authRoutes from './routes/auth.routes.js';
import voteRoutes from './routes/vote.routes.js';
import adminRoutes from './routes/admin.routes.js';
import systemRoutes from './routes/system.routes.js';
import electionRoutes from './routes/election.routes.js';
import tallyRoutes from './routes/tally.routes.js';
import reviewRoutes from './routes/review.routes.js';
import familyRoutes from './routes/family.routes.js';
import recoveryRoutes from './routes/recovery.routes.js';
import metricsRoutes from './routes/metrics.routes.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();

app.disable('x-powered-by');
app.set('trust proxy', 1);

// Forensic correlation ID for every request
app.use((req, res, next) => {
  const incomingId = req.headers['x-request-id'];
  const requestId = (typeof incomingId === 'string' && /^[a-zA-Z0-9_-]{8,64}$/.test(incomingId))
    ? incomingId
    : crypto.randomUUID();
  req.requestId = requestId;
  res.setHeader('X-Request-Id', requestId);
  next();
});

app.use(compression());
// Tight global body limit to mitigate memory exhaustion DoS (OCR routes opt into 10mb explicitly)
app.use(express.json({ limit: '1mb' }));
app.use(cookieParser());
if (process.env.NODE_ENV !== 'test' && process.env.DISABLE_HTTP_LOGS !== 'true') {
  app.use(morgan('dev'));
}

applySecurityMiddleware(app);
app.use('/api', (req, res, next) => {
  if (req.path === '/system/health') return next();
  return apiLimiter(req, res, next);
});

// API Routes
app.use('/api/auth', authRoutes);
app.use('/api/elections', electionRoutes);
app.use('/api/vote', voteRoutes);
app.use('/api/admin', adminRoutes);
app.use('/api/tally', tallyRoutes);
app.use('/api/reviews', reviewRoutes);
app.use('/api/system', systemRoutes);
app.use('/api/family', familyRoutes);
app.use('/api/recovery', recoveryRoutes);
app.use('/api/metrics', metricsRoutes);

// Static frontend serving with cache headers
const frontendDistPath = path.resolve(__dirname, '../../frontend/dist');
app.use(
  '/assets',
  express.static(path.join(frontendDistPath, 'assets'), {
    maxAge: '30d',
    immutable: true
  })
);
app.use(
  express.static(frontendDistPath, {
    maxAge: '1h',
    setHeaders: (res, filePath) => {
      if (filePath.endsWith('index.html') || filePath.endsWith('sw.js')) {
        res.setHeader('Cache-Control', 'no-cache');
      }
    }
  })
);

// API 404 handler
app.all('/api/*', (req, res) => {
  res.status(404).json({ error: `API route not found: ${req.method} ${req.originalUrl}` });
});

// Single Page Application routing fallback
app.get('*', (req, res) => {
  const indexHtml = path.join(frontendDistPath, 'index.html');
  if (fs.existsSync(indexHtml)) {
    res.sendFile(indexHtml);
  } else {
    res.status(200).send(`
      <!DOCTYPE html>
      <html lang="en">
        <head><title>SecureChain Node</title></head>
        <body style="background:#F3F1EB;color:#161B22;font-family:sans-serif;padding:3rem;text-align:center;">
          <h1>SecureChain Node Operational</h1>
          <p style="color:#0E5A4C;">API Gateway active on port ${process.env.PORT || 4000}.</p>
          <p style="color:#555E6B;">Frontend build missing in <code>frontend/dist</code>. Run <code>npm run build</code> in <code>frontend/</code>.</p>
        </body>
      </html>
    `);
  }
});

app.use(errorHandler);

export default app;
