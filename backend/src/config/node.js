// backend/src/config/node.js
import { env } from './env.js';

export const nodeConfig = {
  nodeId: env.NODE_ID,
  validators: env.VALIDATOR_NODES
};