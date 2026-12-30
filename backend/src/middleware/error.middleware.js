// backend/src/middleware/error.middleware.js
export const errorHandler = (err, req, res, _next) => {
  console.error(`[SYSTEM EXCEPTION][${req.requestId || 'no-id'}]: ${err.message}`);

  if (err.type === 'entity.too.large' || err.status === 413) {
    return res.status(413).json({
      error: 'Request payload exceeds maximum allowed size.',
      requestId: req.requestId
    });
  }

  if (err.type === 'entity.parse.failed') {
    return res.status(400).json({ error: 'Malformed JSON payload.', requestId: req.requestId });
  }

  if (err.name === 'ValidationError') {
    return res.status(400).json({ error: err.message, requestId: req.requestId });
  }

  if (err.name === 'UnauthorizedError') {
    return res.status(401).json({ error: 'Cryptographic authorization denied.', requestId: req.requestId });
  }

  if (err.message === 'Origin not allowed by CORS policy') {
    return res.status(403).json({ error: 'Origin not allowed by CORS policy.', requestId: req.requestId });
  }

  res.status(500).json({
    error: 'An internal consensus or processing error occurred.',
    requestId: req.requestId,
    details: process.env.NODE_ENV === 'development' ? err.message : undefined
  });
};