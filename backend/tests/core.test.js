// backend/tests/core.test.js
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import secrets from 'secrets.js-grempe';

import { HomomorphicEngine } from '../src/core/homomorphic.engine.js';
import { Cryptography, Block } from '../src/core/blockchain.js';
import { AIService } from '../src/services/ai.service.js';
import { PQCEngine } from '../src/core/pqc.engine.js';
import { validateUuidParam, validateSchema } from '../src/middleware/validate.middleware.js';
import { castVoteSchema } from '../src/schemas/vote.schema.js';
import { ElectionController } from '../src/controllers/election.controller.js';
import { AuthController, timingSafeMatchSecret, isSafeImageUrl } from '../src/controllers/auth.controller.js';
import { RecoveryController } from '../src/controllers/recovery.controller.js';
import { ReviewController } from '../src/controllers/review.controller.js';
import { TallyController } from '../src/controllers/tally.controller.js';
import { FamilyController } from '../src/controllers/family.controller.js';
import { ZKPService } from '../src/services/zkp.service.js';
import { signConsensusMessage, verifyConsensusEnvelope } from '../src/services/consensus.bus.js';
import { corsOriginValidator } from '../src/config/security.js';

function createMockRes() {
  const res = {
    statusCode: 200,
    body: null,
    status(code) {
      this.statusCode = code;
      return this;
    },
    json(payload) {
      this.body = payload;
      return this;
    }
  };
  return res;
}

describe('HomomorphicEngine & Shamir Threshold Reconstruction', () => {
  it('encrypts, homomorphically aggregates, and decrypts votes accurately with randomized nonces', async () => {
    const { publicKey, privateKey } = HomomorphicEngine.generateKeyPair();
    const c1 = HomomorphicEngine.encrypt(5, publicKey);
    const c1Repeat = HomomorphicEngine.encrypt(5, publicKey);
    assert.notEqual(c1, c1Repeat);

    const c2 = HomomorphicEngine.encrypt(12, publicKey);
    const cSum = await HomomorphicEngine.aggregateBallots([c1, c2], publicKey);
    const decrypted = HomomorphicEngine.decrypt(cSum, privateKey);

    assert.equal(decrypted, 17);
  });

  it('computes encrypted tally and decrypts with 3-of-5 Shamir shares', () => {
    const { publicKey, privateKey } = HomomorphicEngine.generateKeyPair();
    const privHex = Buffer.from(JSON.stringify(privateKey), 'utf8').toString('hex');
    const shares = secrets.share(privHex, 5, 3);

    const voteCounts = [
      { candidate: 'Alice', count: 4 },
      { candidate: 'NOTA', count: 1 }
    ];

    const encryptedTotal = HomomorphicEngine.computeEncryptedTally(voteCounts, publicKey);
    const reconstructedHex = secrets.combine([shares[0], shares[2], shares[4]]);
    const reconstructedKey = JSON.parse(Buffer.from(reconstructedHex, 'hex').toString('utf8'));
    const decrypted = HomomorphicEngine.decryptTally(encryptedTotal, reconstructedKey, voteCounts);

    assert.equal(decrypted.Alice, 4);
    assert.equal(decrypted.NOTA, 1);
  });
});

describe('Blockchain Core & Merkle Root', () => {
  it('handles empty, odd, and even transaction batches deterministically', () => {
    const emptyRoot = Cryptography.generateMerkleRoot([]);
    assert.equal(emptyRoot, Cryptography.hash('EMPTY_BLOCK_MERKLE_ROOT'));

    const oddRoot = Cryptography.generateMerkleRoot([{ a: 1 }, { b: 2 }, { c: 3 }]);
    assert.equal(oddRoot.length, 64);

    const block = new Block(1, emptyRoot, [{ tx: 'v1' }, { tx: 'v2' }]);
    assert.equal(block.index, 1);
    assert.equal(block.hash.length, 64);
  });
});

describe('AI Threat Detection Circuit Breaker', () => {
  it('allows normal ballot batches and flags high-velocity spikes', async () => {
    const safeRes = await AIService.detectAnomalies('shard-global', new Array(10).fill({}));
    assert.equal(safeRes.isSafe, true);

    const spikeRes = await AIService.detectAnomalies('shard-global', new Array(30001).fill({}));
    assert.equal(spikeRes.isSafe, false);
    assert.match(spikeRes.reason, /High velocity/i);
  });
});

describe('PQCEngine Fail-Closed & ECDSA Guarantees', () => {
  it('verifies valid ECDSA signatures and rejects tampered payloads', () => {
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', {
      namedCurve: 'prime256v1',
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
    });

    const sig = PQCEngine.signECDSA(privateKey, 'ballot-commitment-1');
    assert.equal(PQCEngine.verifyECDSA(publicKey, 'ballot-commitment-1', sig), true);
    assert.equal(PQCEngine.verifyECDSA(publicKey, 'tampered', sig), false);
  });

  it('fails closed when Dilithium WASM is absent', async () => {
    await assert.rejects(() => PQCEngine.signDilithium('data'), /FATAL/);
    await assert.rejects(() => PQCEngine.verifyDilithium('data', 'sig'), /FATAL/);
  });
});

describe('API Middleware & Controller Input Validation', () => {
  it('rejects malformed UUID path parameters with HTTP 400', () => {
    const mw = validateUuidParam('electionId');
    let nextCalled = false;

    const badRes = createMockRes();
    mw({ params: { electionId: 'not-a-uuid' } }, badRes, () => { nextCalled = true; });
    assert.equal(badRes.statusCode, 400);
    assert.equal(nextCalled, false);

    const goodRes = createMockRes();
    mw({ params: { electionId: '550e8400-e29b-41d4-a716-446655440000' } }, goodRes, () => { nextCalled = true; });
    assert.equal(nextCalled, true);
  });

  it('validates castVoteSchema via validateSchema middleware', () => {
    const mw = validateSchema(castVoteSchema);
    const badRes = createMockRes();
    let passed = false;

    mw({ body: { electionId: 'bad', candidate: '' } }, badRes, () => { passed = true; });
    assert.equal(badRes.statusCode, 400);
    assert.equal(passed, false);
  });

  it('enforces ElectionController directive type and title checks', async () => {
    const res = createMockRes();
    await ElectionController.create(
      { body: { title: 'Test', type: 'INVALID_TYPE', candidates: [{ name: 'A' }] } },
      res,
      () => {}
    );
    assert.equal(res.statusCode, 400);
    assert.match(res.body.error, /Invalid directive type/);
  });

  it('enforces RecoveryController fragment encoding and size bounds', async () => {
    const resInvalidEncoding = createMockRes();
    await RecoveryController.storeFragment(
      { user: { id: 'u1' }, body: { guardianId: 'g1', encryptedFragment: 'not$valid!' } },
      resInvalidEncoding,
      () => {}
    );
    assert.equal(resInvalidEncoding.statusCode, 400);

    const resOversized = createMockRes();
    await RecoveryController.storeFragment(
      { user: { id: 'u1' }, body: { guardianId: 'g1', encryptedFragment: 'a'.repeat(2049) } },
      resOversized,
      () => {}
    );
    assert.equal(resOversized.statusCode, 413);
  });

  it('enforces ReviewController proofUrl protocol validation', async () => {
    const resJs = createMockRes();
    await ReviewController.submitReview(
      {
        user: { id: 'u1' },
        body: { candidateName: 'Alice', reviewText: 'Valid text', proofUrl: 'javascript:alert(1)' }
      },
      resJs,
      () => {}
    );
    assert.equal(resJs.statusCode, 400);

    const resMalformed = createMockRes();
    await ReviewController.submitReview(
      {
        user: { id: 'u1' },
        body: { candidateName: 'Alice', reviewText: 'Valid text', proofUrl: 'httpfoo' }
      },
      resMalformed,
      () => {}
    );
    assert.equal(resMalformed.statusCode, 400);
  });

  it('rejects mismatched Paillier threshold decryption keys', () => {
    const { publicKey } = HomomorphicEngine.generateKeyPair();
    const voteCounts = [{ candidate: 'Alice', count: 3 }];
    const encryptedTotal = HomomorphicEngine.computeEncryptedTally(voteCounts, publicKey);

    assert.throws(
      () => HomomorphicEngine.decryptTally(encryptedTotal, { lambda: '123', mu: '456', n: publicKey.n }, voteCounts),
      /verification failed/i
    );
  });

  it('fails closed on invalid ZKP payloads and enforces CORS allowlist', async () => {
    const zkpValid = await ZKPService.verify(null, null);
    assert.equal(zkpValid, false);

    let allowedResult = null;
    corsOriginValidator('http://localhost:3000', (err, ok) => {
      allowedResult = { err, ok };
    });
    assert.equal(allowedResult.err, null);
    assert.equal(allowedResult.ok, true);

    let blockedResult = null;
    corsOriginValidator('https://evil.example', (err, ok) => {
      blockedResult = { err, ok };
    });
    assert.ok(blockedResult.err instanceof Error);
    assert.equal(blockedResult.ok, false);
  });

  it('enforces TallyController threshold share count and FamilyController payload bounds', async () => {
    const tallyRes = createMockRes();
    await TallyController.executeDecryptionCeremony(
      { params: { electionId: '550e8400-e29b-41d4-a716-446655440000' }, body: { keyShares: ['s1', 's2'] } },
      tallyRes,
      () => {}
    );
    assert.equal(tallyRes.statusCode, 400);

    const famRes = createMockRes();
    await FamilyController.verifyFamilyDocument(
      { body: { imageBase64: 'a'.repeat(9_600_000), sponsorName: 'Alice', newMemberName: 'Bob' } },
      famRes,
      () => {}
    );
    assert.equal(famRes.statusCode, 413);
  });

  it('enforces constant-time admin check, safe image URLs, and auth input bounds', async () => {
    assert.equal(timingSafeMatchSecret('super-secret', 'super-secret'), true);
    assert.equal(timingSafeMatchSecret('wrong', 'super-secret'), false);
    assert.equal(timingSafeMatchSecret('super-secret', undefined), false);

    assert.equal(isSafeImageUrl('https://example.org/avatar.png'), true);
    assert.equal(isSafeImageUrl('javascript:alert(1)'), false);
    assert.equal(isSafeImageUrl('data:image/svg+xml,<svg onload=alert(1)>'), false);

    const weakPwRes = createMockRes();
    await AuthController.register(
      { body: { full_name: 'Alice Example', email: 'alice@example.org', password: 'short', public_key: 'pk' } },
      weakPwRes,
      () => {}
    );
    assert.equal(weakPwRes.statusCode, 400);

    const bigPwRes = createMockRes();
    await AuthController.register(
      { body: { full_name: 'Alice Example', email: 'alice@example.org', password: 'a'.repeat(129), public_key: 'pk' } },
      bigPwRes,
      () => {}
    );
    assert.equal(bigPwRes.statusCode, 400);

    const badEmailRes = createMockRes();
    await AuthController.register(
      { body: { full_name: 'Alice Example', email: '@', password: 'StrongPassword1', public_key: 'pk' } },
      badEmailRes,
      () => {}
    );
    assert.equal(badEmailRes.statusCode, 400);

    const badPhotoRes = createMockRes();
    await AuthController.register(
      {
        body: {
          full_name: 'Alice Example',
          email: 'alice@example.org',
          password: 'StrongPassword1',
          public_key: 'pk',
          photoUrl: 'javascript:alert(1)'
        }
      },
      badPhotoRes,
      () => {}
    );
    assert.equal(badPhotoRes.statusCode, 400);
  });

  it('rejects non-numeric/oversized Groth16 field elements in castVoteSchema', () => {
    const mw = validateSchema(castVoteSchema);
    const res = createMockRes();
    let passed = false;
    mw(
      {
        body: {
          electionId: '550e8400-e29b-41d4-a716-446655440000',
          candidate: 'Alice',
          proof: {
            pi_a: ['not-a-number', '1'],
            pi_b: [['1', '2'], ['3', '4']],
            pi_c: ['1', '2'],
            protocol: 'groth16',
            curve: 'bn128'
          },
          publicSignals: ['123', '456']
        }
      },
      res,
      () => { passed = true; }
    );
    assert.equal(res.statusCode, 400);
    assert.equal(passed, false);
  });

  it('signs, verifies, and rejects tampered or stale PBFT consensus envelopes', () => {
    const secret = 'test-pbft-cluster-secret-32-chars-minimum';
    const env = signConsensusMessage({ type: 'PREPARE', node: 'node-1', index: 4 }, secret);
    assert.equal(verifyConsensusEnvelope(env, secret).valid, true);

    const tampered = { ...env, payload: { ...env.payload, index: 99 } };
    assert.equal(verifyConsensusEnvelope(tampered, secret).valid, false);

    const stale = signConsensusMessage({ type: 'COMMIT', node: 'node-2', index: 4 }, secret);
    assert.equal(verifyConsensusEnvelope(stale, secret, Date.now() + 120_000).valid, false);
  });
});
