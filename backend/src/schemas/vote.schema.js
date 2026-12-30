// backend/src/schemas/vote.schema.js
import { z } from 'zod';

const fieldElement = z.string().min(1).max(128).regex(/^(0x)?[0-9a-fA-F]+$/, 'Invalid cryptographic field element.');

// Strictly define what a valid ZK-Vote payload looks like
export const castVoteSchema = z.object({
  electionId: z.string().uuid({ message: 'Invalid Election ID format.' }),
  candidate: z.string().trim().min(1).max(255),
  // The proof must be an object containing bounded Groth16 mathematical arrays
  proof: z.object({
    pi_a: z.array(fieldElement).min(2).max(4),
    pi_b: z.array(z.array(fieldElement).min(2).max(4)).min(2).max(4),
    pi_c: z.array(fieldElement).min(2).max(4),
    protocol: z.string().min(1).max(32),
    curve: z.string().min(1).max(32)
  }),
  // Public signals must contain at least the nullifier and Merkle root (bounded to prevent DoS)
  publicSignals: z.array(fieldElement).min(2).max(16)
});