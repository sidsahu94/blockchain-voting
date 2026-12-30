// backend/src/services/pbft.service.js
import { env } from '../config/env.js';
import { ConsensusBus } from './consensus.bus.js';
import { pool } from '../config/database.js';

// Maps for consensus state management
const consensusState = {
  prePrepare: new Map(),
  prepare: new Map(),
  commit: new Map()
};

const quorum = () => {
  const N = env.VALIDATOR_NODES.length;
  return Math.floor((2 * N) / 3) + 1;
};

// Garbage Collection to clean finalized blocks from memory
const cleanUpOldBlocks = (currentIndex) => {
  const threshold = currentIndex - 10;
  for (const key of consensusState.prePrepare.keys()) {
    if (key < threshold) {
      consensusState.prePrepare.delete(key);
      consensusState.prepare.delete(key);
      consensusState.commit.delete(key);
    }
  }
};

export const PBFTService = {
  start() {
    ConsensusBus.subscribe(this.handleMessage.bind(this));
    console.log(`🛡️ PBFT Consensus Engine Subscribed as [${env.NODE_ID}]`);
  },

  async proposeBlock(block) {
    const message = {
      type: 'PRE-PREPARE',
      node: env.NODE_ID,
      block
    };
    await ConsensusBus.broadcast(message);
  },

  async handleMessage(message) {
    if (!message || !message.type) return;
    if (message.node && !env.VALIDATOR_NODES.includes(message.node)) return;

    switch (message.type) {
      case 'PRE-PREPARE':
        if (!message.block) return;
        consensusState.prePrepare.set(message.block.index, message.block);
        await ConsensusBus.broadcast({
          type: 'PREPARE',
          node: env.NODE_ID,
          index: message.block.index
        });
        break;

      case 'PREPARE':
        if (!consensusState.prepare.has(message.index)) {
          consensusState.prepare.set(message.index, new Set());
        }
        consensusState.prepare.get(message.index).add(message.node);

        if (consensusState.prepare.get(message.index).size >= quorum()) {
          await ConsensusBus.broadcast({
            type: 'COMMIT',
            node: env.NODE_ID,
            index: message.index
          });
        }
        break;

      case 'COMMIT':
        if (!consensusState.commit.has(message.index)) {
          consensusState.commit.set(message.index, new Set());
        }
        consensusState.commit.get(message.index).add(message.node);

        if (consensusState.commit.get(message.index).size >= quorum() && consensusState.prePrepare.has(message.index)) {
          await this.finalizeBlock(message.index);
          
          consensusState.prePrepare.delete(message.index);
          consensusState.prepare.delete(message.index);
          consensusState.commit.delete(message.index);
          
          cleanUpOldBlocks(message.index);
        }
        break;
    }
  },

  async finalizeBlock(index) {
    const block = consensusState.prePrepare.get(index);
    if (!block) return;
    
    let client;
    try {
      client = await pool.connect();
      await client.query('BEGIN');

      await client.query(
        `INSERT INTO blocks (index, timestamp, merkle_root, previous_hash, hash, nonce)
         VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (index) DO NOTHING`,
        [
          block.index,
          block.timestamp,
          block.merkleRoot,
          block.previousHash,
          block.hash,
          block.nonce || 0
        ]
      );

      if (block.transactions && block.transactions.length > 0) {
        // Extract both UUIDs and nullifier hashes (supporting both Postgres and memory formats)
        const voteIds = block.transactions
          .map(tx => tx.id)
          .filter(Boolean);

        const nullifierHashes = block.transactions
          .map(tx => tx.nullifier_hash || tx.nullifierHash || (tx.publicSignals && tx.publicSignals[0]))
          .filter(Boolean);

        if (voteIds.length > 0) {
          await client.query(
            `UPDATE votes 
             SET status = 'MINED', block_index = $1 
             WHERE id = ANY($2::uuid[]) AND status = 'PENDING'`,
            [block.index, voteIds]
          );
        } else if (nullifierHashes.length > 0) {
          await client.query(
            `UPDATE votes 
             SET status = 'MINED', block_index = $1 
             WHERE nullifier_hash = ANY($2::text[]) AND status = 'PENDING'`,
            [block.index, nullifierHashes]
          );
        }
      }

      await client.query('COMMIT');
      console.log(`✅ Block ${index} finalized via PBFT with ${block.transactions.length} votes.`);
    } catch (error) {
      if (client) await client.query('ROLLBACK');
      console.error(`🚨 PBFT Finalization Error on block ${index}:`, error.message);
    } finally {
      if (client) client.release();
    }
  }
};