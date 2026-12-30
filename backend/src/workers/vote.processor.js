// backend/src/workers/vote.processor.js
import { connectRabbitMQ, VOTE_QUEUE } from '../config/rabbitmq.js';
import { pool } from '../config/database.js';
import { ZKPService } from '../services/zkp.service.js';

const startVoteProcessor = async () => {
  const channel = await connectRabbitMQ();
  
  channel.prefetch(10); 
  console.log('⚙️ ZK-Prover Worker listening for mempool transactions...');

  channel.consume(VOTE_QUEUE, async (msg) => {
    if (msg !== null) {
      const payload = JSON.parse(msg.content.toString());
      
      try {
        await processVote(payload);
        channel.ack(msg);
      } catch (error) {
        console.error(`🚨 Vote Rejected/Failed: ${error.message}`);
        // 🛠️ FIX: Do not requeue poison pills. In production, route to a DLQ.
        channel.nack(msg, false, false); 
      }
    }
  });
};

const processVote = async (payload) => {
  const { electionId, candidate, proof, publicSignals } = payload;
  const nullifierHash = publicSignals?.[0];

  if (!electionId || !candidate || !nullifierHash) {
    throw new Error('Malformed vote payload.');
  }

  // 0. Validate election is ACTIVE and candidate is declared on the directive
  const { rows: electionRows } = await pool.query(
    'SELECT status, election_type, candidates FROM elections WHERE id = $1',
    [electionId]
  );

  if (!electionRows[0] || electionRows[0].status !== 'ACTIVE') {
    throw new Error('Election not found or not active.');
  }

  const rawCandidates = typeof electionRows[0].candidates === 'string'
    ? JSON.parse(electionRows[0].candidates)
    : (electionRows[0].candidates || []);

  const allowedCandidates = new Set(
    rawCandidates.map((c) => (typeof c === 'string' ? c : c?.name)).filter(Boolean)
  );
  allowedCandidates.add('NOTA');
  if (electionRows[0].election_type === 'RECALL') {
    allowedCandidates.add('RECALL_YES');
    allowedCandidates.add('RECALL_NO');
  }
  if (!allowedCandidates.has(candidate)) {
    throw new Error('Invalid candidate for directive.');
  }

  // 1. Verify the Zero-Knowledge Proof Math
  const isValidProof = await ZKPService.verify(proof, publicSignals);
  if (!isValidProof) throw new Error('Zero-Knowledge Proof verification failed.');

  // 2. Secure Validation: Atomic Database Insert (Fixes Race Condition)
  try {
    // Insert as PENDING so the miner worker can pick it up via Postgres
    await pool.query(
      `INSERT INTO votes (election_id, candidate, signature, nullifier_hash, status)
       VALUES ($1, $2, $3, $4, 'PENDING')`,
      [electionId, candidate, JSON.stringify(proof), nullifierHash]
    );
    console.log(`Valid Ballot Queued for Mining. Nullifier: ${nullifierHash.substring(0, 8)}...`);
  } catch (dbErr) {
    // Rely on PostgreSQL UNIQUE constraint to prevent double-spending concurrently
    if (dbErr.code === '23505') {
      throw new Error('Double voting detected. Nullifier spent.');
    }
    throw dbErr;
  }
};

startVoteProcessor();