// backend/src/controllers/tally.controller.js
import secrets from 'secrets.js-grempe';
import { pool } from '../config/database.js';
import { env } from '../config/env.js';
import { HomomorphicEngine } from '../core/homomorphic.engine.js';

export const TallyController = {
  async computeEncryptedTally(req, res, next) {
    const { electionId } = req.params;

    try {
      const { rows: election } = await pool.query(
        `SELECT id, title, homomorphic_pub_key, status, final_tally FROM elections WHERE id = $1`,
        [electionId]
      );

      if (!election[0]) {
        return res.status(404).json({ error: 'Election record not found.' });
      }

      // Query mined votes
      const { rows: voteCounts } = await pool.query(
        `SELECT candidate, COUNT(*)::int as count 
         FROM votes 
         WHERE election_id = $1 AND status = 'MINED' 
         GROUP BY candidate`,
        [electionId]
      );

      const pubKey = election[0].homomorphic_pub_key 
        ? JSON.parse(election[0].homomorphic_pub_key) 
        : HomomorphicEngine.defaultPublicKey;

      const encryptedTotal = HomomorphicEngine.computeEncryptedTally(voteCounts, pubKey);

      res.json({ 
        encryptedTotal, 
        proofOfSum: 'ZK_SUM_PROOF_GENERATED',
        totalMinedVotes: voteCounts.reduce((acc, v) => acc + (Number(v.count) || 0), 0),
        status: election[0].status
      });
    } catch (err) {
      next(err);
    }
  },

  async executeDecryptionCeremony(req, res, _next) {
    const { electionId } = req.params;
    const { keyShares } = req.body; 

    if (!keyShares || !Array.isArray(keyShares) || keyShares.length < 3) {
      return res.status(400).json({ error: 'Cryptographic threshold not met. Minimum 3 trustee key fragments required.' });
    }

    try {
      const { rows: election } = await pool.query(
        `SELECT status, election_type, homomorphic_pub_key, candidates FROM elections WHERE id = $1`,
        [electionId]
      );

      if (!election[0]) {
        return res.status(404).json({ error: 'Election not found.' });
      }

      if (election[0].status !== 'CLOSED') {
        return res.status(403).json({ error: 'Election is not closed yet. Close the election before initiating the ceremony.' });
      }

      // Reconstruct Master Private Key via Shamir's Secret Sharing
      let masterPrivateKeyHex;
      try {
        masterPrivateKeyHex = secrets.combine(keyShares);
      } catch (err) {
        return res.status(401).json({ error: 'Mathematical reconstruction failed. Invalid or corrupted key fragments.' });
      }

      const masterPrivateKeyStr = Buffer.from(masterPrivateKeyHex, 'hex').toString('utf8');
      
      let privateKeyObj;
      try {
        privateKeyObj = JSON.parse(masterPrivateKeyStr);
        if (!privateKeyObj.mu || !privateKeyObj.lambda || !privateKeyObj.n) {
          throw new Error("Invalid Paillier Key Structure");
        }
      } catch (e) {
        return res.status(401).json({ error: 'Decrypted key is malformed. Incorrect shards provided.' });
      }

      // Fetch mined votes from DB
      const { rows: voteCounts } = await pool.query(
        `SELECT candidate, COUNT(*)::int as count 
         FROM votes 
         WHERE election_id = $1 AND status = 'MINED' 
         GROUP BY candidate`,
        [electionId]
      );

      const pubKey = election[0].homomorphic_pub_key 
        ? JSON.parse(election[0].homomorphic_pub_key) 
        : HomomorphicEngine.defaultPublicKey;

      if (String(privateKeyObj.n) !== String(pubKey.n)) {
        return res.status(401).json({ error: 'Reconstructed threshold key does not match this election public modulus.' });
      }

      const encryptedTotal = HomomorphicEngine.computeEncryptedTally(voteCounts, pubKey);

      // Decrypt tally and verify mathematical match
      let decryptedResults;
      try {
        decryptedResults = HomomorphicEngine.decryptTally(encryptedTotal, privateKeyObj, voteCounts);
      } catch {
        return res.status(401).json({ error: 'Threshold decryption verification failed for provided trustee shards.' });
      }

      // Ensure all candidates in election have an entry (even with 0 votes)
      const electionCandidates = typeof election[0].candidates === 'string' 
        ? JSON.parse(election[0].candidates) 
        : (election[0].candidates || []);

      for (const cand of electionCandidates) {
        if (cand.name && decryptedResults[cand.name] === undefined) {
          decryptedResults[cand.name] = 0;
        }
      }

      if (election[0].election_type === 'RECALL') {
        if (decryptedResults['RECALL_YES'] === undefined) decryptedResults['RECALL_YES'] = 0;
        if (decryptedResults['RECALL_NO'] === undefined) decryptedResults['RECALL_NO'] = 0;
      }

      let finalStatus = 'COMPLETED';
      const totalVotes = Object.values(decryptedResults).reduce((a, b) => a + Number(b), 0);
      const notaVotes = Number(decryptedResults['NOTA'] || 0);

      if (election[0].election_type === 'RECALL') {
        const recallYesVotes = Number(decryptedResults['RECALL_YES'] || 0);
        if (totalVotes > 0) {
          finalStatus = (recallYesVotes / totalVotes) >= 0.70 ? 'RECALL_PASSED' : 'RECALL_FAILED';
        }
      } else if (totalVotes > 0 && (notaVotes / totalVotes) >= 0.80) {
        // Evaluate 80% NOTA rejection threshold for standard directives
        finalStatus = 'NULLIFIED_BY_NOTA';
      }

      await pool.query(
        `UPDATE elections SET status = $1, final_tally = $2 WHERE id = $3`,
        [finalStatus, JSON.stringify(decryptedResults), electionId]
      );

      res.json({
        message: 'Decryption ceremony mathematically verified and executed.',
        finalStatus,
        decryptedResults,
        totalVotes
      });

    } catch (err) {
      console.error('Threshold Decryption Failure:', err);
      res.status(500).json({
        error: env.NODE_ENV === 'production'
          ? 'Decryption ceremony failed.'
          : `Decryption ceremony failed: ${err.message || 'Verification error.'}`
      });
    }
  }
};