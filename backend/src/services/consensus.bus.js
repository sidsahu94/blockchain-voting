// backend/src/services/consensus.bus.js
import crypto from 'crypto';
import { redisPub, redisSub } from '../config/redis.js';
import { env } from '../config/env.js';
import EventEmitter from 'events';

const PBFT_CHANNEL = 'pbft_consensus_channel';
const MAX_MESSAGE_AGE_MS = 60_000;

export const getClusterKey = () => process.env.PBFT_CLUSTER_SECRET || env.JWT_SECRET;

export const signConsensusMessage = (message, secret = getClusterKey()) => {
  const payload = {
    ...message,
    node: message.node || env.NODE_ID,
    ts: Date.now()
  };
  const body = JSON.stringify(payload);
  const sig = crypto.createHmac('sha256', secret).update(body).digest('hex');
  return { payload, sig };
};

export const verifyConsensusEnvelope = (envelope, secret = getClusterKey(), now = Date.now()) => {
  if (!envelope || typeof envelope !== 'object' || !envelope.payload || typeof envelope.sig !== 'string') {
    return { valid: false, reason: 'Missing envelope payload or signature.' };
  }
  const { payload, sig } = envelope;
  if (typeof payload.ts !== 'number' || Math.abs(now - payload.ts) > MAX_MESSAGE_AGE_MS) {
    return { valid: false, reason: 'Consensus message timestamp outside freshness window.' };
  }
  if (!/^[a-fA-F0-9]{64}$/.test(sig)) {
    return { valid: false, reason: 'Malformed consensus signature.' };
  }
  const expected = crypto.createHmac('sha256', secret).update(JSON.stringify(payload)).digest();
  const provided = Buffer.from(sig, 'hex');
  if (expected.length !== provided.length || !crypto.timingSafeEqual(expected, provided)) {
    return { valid: false, reason: 'Invalid consensus HMAC signature.' };
  }
  return { valid: true, message: payload };
};

class ConsensusBusEmitter extends EventEmitter {
  constructor() {
    super();
    this.isSubscribed = false;
    this.useRedis = false;
  }

  async broadcast(message) {
    const envelope = signConsensusMessage(message);

    // Attempt Redis broadcast if connected
    if (redisPub && (redisPub.status === 'ready' || redisPub.status === 'connect')) {
      try {
        await redisPub.publish(PBFT_CHANNEL, JSON.stringify(envelope));
        return;
      } catch {
        // Fallback to in-process emitter
      }
    }

    // In-process fallback
    setImmediate(() => {
      this.emit(PBFT_CHANNEL, envelope);
    });
  }

  async subscribe(callback) {
    if (this.isSubscribed) return;

    const dispatchVerified = (envelope) => {
      const check = verifyConsensusEnvelope(envelope);
      if (!check.valid) {
        console.warn(`Dropped unverified PBFT message: ${check.reason}`);
        return;
      }
      callback(check.message);
    };

    if (redisSub && (redisSub.status === 'ready' || redisSub.status === 'connect')) {
      try {
        await redisSub.subscribe(PBFT_CHANNEL);
        this.useRedis = true;
        redisSub.on('message', (channel, raw) => {
          if (channel === PBFT_CHANNEL) {
            try {
              dispatchVerified(JSON.parse(raw));
            } catch (error) {
              console.error('Failed to parse PBFT message from Consensus Bus:', error.message);
            }
          }
        });
      } catch {
        // Continue to local listener
      }
    }

    // Always register local in-process fallback listener
    this.on(PBFT_CHANNEL, dispatchVerified);

    this.isSubscribed = true;
  }
}

export const ConsensusBus = new ConsensusBusEmitter();