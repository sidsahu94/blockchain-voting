// backend/src/middleware/validate.middleware.js
import { ZodError } from 'zod';

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// Higher-order function to validate incoming request bodies against a Zod schema
export const validateSchema = (schema) => (req, res, next) => {
  try {
    schema.parse(req.body);
    next();
  } catch (err) {
    if (err instanceof ZodError) {
      const errorMessages = err.errors.map((issue) => `${issue.path.join('.')}: ${issue.message}`);
      return res.status(400).json({ error: 'Invalid cryptographic payload format', details: errorMessages });
    }
    res.status(500).json({ error: 'Internal validation error' });
  }
};

// Reject malformed UUID path parameters before hitting PostgreSQL
export const validateUuidParam = (paramName = 'id') => (req, res, next) => {
  const val = req.params?.[paramName];
  if (!val || typeof val !== 'string' || !UUID_REGEX.test(val)) {
    return res.status(400).json({ error: `Invalid UUID format for parameter "${paramName}".` });
  }
  next();
};
