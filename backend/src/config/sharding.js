// backend/src/config/sharding.js
import { Pool } from 'pg';

// Configuration for multiple regional database shards
const shardConfigs = {
    GLOBAL: process.env.DB_URL_GLOBAL,
    NORTH_AMERICA: process.env.DB_URL_NA,
    EUROPE: process.env.DB_URL_EU,
    ASIA: process.env.DB_URL_ASIA
};

const pools = {};
Object.keys(shardConfigs).forEach(region => {
    if (shardConfigs[region]) {
        pools[region] = new Pool({ connectionString: shardConfigs[region] });
    }
});

export const getShard = (region = 'GLOBAL') => {
    return pools[region] || pools['GLOBAL'];
};

export const initShards = async () => {
    for (const region of Object.keys(pools)) {
        console.log(`📡 Initializing Shard: ${region}`);
        // Run migrations on each shard...
    }
};