// backend/src/config/redis.js
import Redis from 'ioredis';
import { env } from './env.js';

let loggedOffline = false;

const createRedisOptions = () => ({
  lazyConnect: env.NODE_ENV === 'test',
  enableOfflineQueue: env.NODE_ENV !== 'test',
  retryStrategy: (times) => {
    if (env.NODE_ENV === 'test') {
      return null;
    }
    if (env.NODE_ENV !== 'production' && times > 3) {
      if (!loggedOffline) {
        console.warn('Redis unavailable locally. Using in-memory fallback.');
        loggedOffline = true;
      }
      return null; // Stop retry loop in local dev if Redis is absent
    }
    return Math.min(times * 250, 10000);
  },
  maxRetriesPerRequest: env.NODE_ENV === 'test' ? 0 : 5
});

export const redis = new Redis(env.REDIS_URL, createRedisOptions());
export const redisPub = new Redis(env.REDIS_URL, createRedisOptions());
export const redisSub = new Redis(env.REDIS_URL, createRedisOptions());

redis.on('connect', () => {
  loggedOffline = false;
  console.log('Redis Data Store Connected');
});

const handleRedisError = (label) => (err) => {
  if (!loggedOffline) {
    console.warn(`Redis (${label}) connection notice:`, err.message);
  }
};

redis.on('error', handleRedisError('client'));
redisPub.on('error', handleRedisError('pub'));
redisSub.on('error', handleRedisError('sub'));
