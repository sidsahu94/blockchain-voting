// backend/src/config/env.js
import dotenv from 'dotenv';
import { z } from 'zod';

dotenv.config();

const EnvSchema = z.object({
  NODE_ENV: z.enum(['development', 'production', 'test']).default('development'),
  PORT: z.string().default('4000'),

  DATABASE_URL: z.string().min(1, 'DATABASE_URL is required'),
  REDIS_URL: z.string().min(1, 'REDIS_URL is required'),

  JWT_SECRET: z.string().min(32, 'JWT_SECRET must be at least 32 characters'),
  ADMIN_SECRET_CODE: z.string().optional(),

  CLIENT_URL: z.string().url().optional().default('http://localhost:3000'),

  L1_RPC_URL: z.string().url().optional(),
  L1_ADMIN_PRIVATE_KEY: z.string().optional(),
  L1_CONTRACT_ADDRESS: z.string().optional(),

  NODE_ID: z.string().default('node-1'),
  VALIDATOR_NODES: z.string().default('node-1,node-2,node-3,node-4')
});

const parsed = EnvSchema.safeParse(process.env);

if (!parsed.success) {
  console.error('\nINVALID ENVIRONMENT CONFIGURATION\n');
  console.error(parsed.error.format());
  process.exit(1);
}

export const env = {
  NODE_ENV: parsed.data.NODE_ENV,
  PORT: Number(parsed.data.PORT),
  DATABASE_URL: parsed.data.DATABASE_URL,
  REDIS_URL: parsed.data.REDIS_URL,
  JWT_SECRET: parsed.data.JWT_SECRET,
  ADMIN_SECRET_CODE: parsed.data.ADMIN_SECRET_CODE,
  CLIENT_URL: parsed.data.CLIENT_URL,
  L1_RPC_URL: parsed.data.L1_RPC_URL,
  L1_ADMIN_PRIVATE_KEY: parsed.data.L1_ADMIN_PRIVATE_KEY,
  L1_CONTRACT_ADDRESS: parsed.data.L1_CONTRACT_ADDRESS,
  NODE_ID: parsed.data.NODE_ID,
  VALIDATOR_NODES: parsed.data.VALIDATOR_NODES.split(',')
};
