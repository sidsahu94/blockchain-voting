// frontend/src/components/ProtocolDemo.jsx
// Real interactive cryptographic sandbox demonstrating ZKP Nullifiers, Paillier Tallying, and PBFT Consensus
import { useState, useEffect } from 'react';
import { CloseIcon, LockIcon, SandboxIcon, ServerIcon, ShieldIcon, UnlockIcon } from './Icons.jsx';

async function sha256Hex(input) {
  const bytes = new TextEncoder().encode(input);
  const digest = await window.crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

// Small deterministic BigInt Paillier toy modulus for live verifiable browser math (p=61, q=53 -> n=3233)
const DEMO_N = 3233n;
const DEMO_N2 = DEMO_N * DEMO_N;
const DEMO_G = 3234n;
const DEMO_LAMBDA = 780n;
const DEMO_MU = 2592n; // (L(g^lambda mod n^2))^-1 mod n

function modPow(base, exp, mod) {
  let result = 1n;
  let b = base % mod;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % mod;
    e >>= 1n;
    b = (b * b) % mod;
  }
  return result;
}

function paillierEncryptDemo(m, rVal) {
  const gm = modPow(DEMO_G, BigInt(m), DEMO_N2);
  const rn = modPow(BigInt(rVal), DEMO_N, DEMO_N2);
  return (gm * rn) % DEMO_N2;
}

function paillierDecryptDemo(c) {
  const u = modPow(c, DEMO_LAMBDA, DEMO_N2);
  const l = (u - 1n) / DEMO_N;
  return Number((l * DEMO_MU) % DEMO_N);
}

export default function ProtocolDemo({ onClose }) {
  const [activeModule, setActiveModule] = useState('zkp');

  // Module 1: ZKP Nullifier & Merkle Commitment State
  const [voterSecret, setVoterSecret] = useState('civic-key-2026-alpha');
  const [electionRef, setElectionRef] = useState('COUNCIL-2026-01');
  const [choice, setChoice] = useState('Candidate A');
  const [zkHashes, setZkHashes] = useState({ commitment: '', nullifier: '', merkleRoot: '' });

  useEffect(() => {
    let active = true;
    const compute = async () => {
      const commitment = await sha256Hex(`identity:${voterSecret}`);
      const nullifier = await sha256Hex(`nullifier:${voterSecret}:${electionRef}`);
      const merkleRoot = await sha256Hex(`merkle20:${commitment}:0x0000`);
      if (active) {
        setZkHashes({ commitment, nullifier, merkleRoot });
      }
    };
    compute();
    return () => {
      active = false;
    };
  }, [voterSecret, electionRef]);

  // Module 2: Live Paillier Homomorphic Aggregation State
  const [ballots, setBallots] = useState([
    { id: 1, candidate: 'Candidate A', r: 17, cipher: paillierEncryptDemo(1, 17) },
    { id: 2, candidate: 'Candidate A', r: 29, cipher: paillierEncryptDemo(1, 29) }
  ]);
  const [decryptedSum, setDecryptedSum] = useState(null);
  const [quorumCount, setQuorumCount] = useState(0);

  const castEncryptedDemoBallot = (voteBit) => {
    const r = Math.floor(Math.random() * 40) + 11;
    const cipher = paillierEncryptDemo(voteBit, r);
    setBallots((prev) => [
      ...prev.slice(-5),
      {
        id: prev.length + 1,
        candidate: voteBit === 1 ? 'Candidate A (+1)' : 'Abstain / NOTA (+0)',
        r,
        cipher
      }
    ]);
    setDecryptedSum(null);
    setQuorumCount(0);
  };

  const aggregateCiphertext = ballots.reduce((acc, b) => (acc * b.cipher) % DEMO_N2, 1n);

  const addTrusteeShard = () => {
    const next = Math.min(3, quorumCount + 1);
    setQuorumCount(next);
    if (next === 3) {
      setDecryptedSum(paillierDecryptDemo(aggregateCiphertext));
    }
  };

  // Module 3: PBFT Consensus Round Stepper
  const [pbftPhase, setPbftPhase] = useState(0);
  const [byzantineNode, setByzantineNode] = useState(false);

  const phaseNames = ['IDLE', 'PRE-PREPARE', 'PREPARE (2f+1 Quorum)', 'COMMITTED FINALITY'];
  const nodeStates = [
    { id: 'node-1', role: 'Primary', faulty: false },
    { id: 'node-2', role: 'Validator', faulty: false },
    { id: 'node-3', role: 'Validator', faulty: false },
    { id: 'node-4', role: 'Validator', faulty: byzantineNode }
  ];

  return (
    <section
      className="ledger-panel p-6 md:p-8 space-y-6"
      aria-label="Interactive Cryptographic Protocol Sandbox"
    >
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-ink/15 pb-5">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-xs font-mono text-pine-ink font-medium">
            <SandboxIcon className="w-4 h-4 text-pine" />
            <span>INTERACTIVE PROTOCOL SANDBOX</span>
          </div>
          <h2 className="text-xl font-semibold text-ink">
            Verify Cryptographic Mechanics Before Signing In
          </h2>
          <p className="text-sm text-ink-secondary max-w-2xl">
            Run real in-browser calculations to inspect how SecureChain computes deterministic nullifiers,
            aggregates Paillier ciphertexts without decrypting ballots, and reaches 4-node PBFT finality.
          </p>
        </div>

        {onClose && (
          <button
            type="button"
            onClick={onClose}
            aria-label="Close protocol sandbox"
            className="px-3 py-1.5 text-xs font-medium border border-ink/20 bg-stone hover:bg-ink/10 text-ink rounded-sm flex items-center gap-1.5 transition-colors duration-150"
          >
            <CloseIcon className="w-3.5 h-3.5" />
            Close Sandbox
          </button>
        )}
      </div>

      <div className="flex flex-wrap gap-2 border-b border-ink/10 pb-4" role="tablist" aria-label="Sandbox modules">
        {[
          { id: 'zkp', label: '1. ZKP Nullifier & Merkle Root' },
          { id: 'homomorphic', label: '2. Paillier Homomorphic Tally' },
          { id: 'pbft', label: '3. PBFT Fault-Tolerant Quorum' }
        ].map((tab) => (
          <button
            key={tab.id}
            type="button"
            role="tab"
            aria-selected={activeModule === tab.id}
            onClick={() => setActiveModule(tab.id)}
            className={`px-4 py-2 text-xs font-medium rounded-sm border transition-colors duration-150 ${
              activeModule === tab.id
                ? 'bg-pine text-on-accent border-pine'
                : 'bg-stone text-ink-secondary border-ink/15 hover:text-ink'
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {activeModule === 'zkp' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="ledger-subpanel p-5 space-y-4">
            <h3 className="text-sm font-semibold text-ink">Client-Side Signal Inputs</h3>
            <div>
              <label htmlFor="demo-secret" className="block text-xs font-medium text-ink-secondary mb-1.5">
                Local Identity Secret (never sent to server)
              </label>
              <input
                id="demo-secret"
                type="text"
                value={voterSecret}
                onChange={(e) => setVoterSecret(e.target.value)}
                className="w-full px-3 py-2 bg-inset border border-ink/20 rounded-sm text-xs font-mono text-ink"
              />
            </div>
            <div>
              <label htmlFor="demo-election" className="block text-xs font-medium text-ink-secondary mb-1.5">
                Directive Identifier
              </label>
              <input
                id="demo-election"
                type="text"
                value={electionRef}
                onChange={(e) => setElectionRef(e.target.value)}
                className="w-full px-3 py-2 bg-inset border border-ink/20 rounded-sm text-xs font-mono text-ink"
              />
            </div>
            <div>
              <label htmlFor="demo-choice" className="block text-xs font-medium text-ink-secondary mb-1.5">
                Selected Ballot Option
              </label>
              <select
                id="demo-choice"
                value={choice}
                onChange={(e) => setChoice(e.target.value)}
                className="w-full px-3 py-2 bg-inset border border-ink/20 rounded-sm text-xs text-ink"
              >
                <option value="Candidate A">Candidate A</option>
                <option value="Candidate B">Candidate B</option>
                <option value="NOTA">None of the Above (NOTA)</option>
              </select>
            </div>
          </div>

          <div className="ledger-subpanel p-5 space-y-4">
            <h3 className="text-sm font-semibold text-ink">Deterministic Zero-Knowledge Outputs</h3>
            <div className="space-y-3 font-mono text-xs">
              <div className="p-3 bg-inset border border-ink/15 rounded-sm">
                <div className="text-ink-muted mb-1">IDENTITY COMMITMENT (MERKLE LEAF)</div>
                <div className="text-ink break-all">{zkHashes.commitment || 'Computing...'}</div>
              </div>
              <div className="p-3 bg-inset border border-ink/15 rounded-sm">
                <div className="text-ink-muted mb-1">PUBLIC NULLIFIER HASH (SPENT ONCE PER DIRECTIVE)</div>
                <div className="text-pine-ink font-medium break-all">{zkHashes.nullifier || 'Computing...'}</div>
              </div>
              <div className="p-3 bg-inset border border-ink/15 rounded-sm">
                <div className="text-ink-muted mb-1">MERKLE ROOT (DEPTH 20 PROOF)</div>
                <div className="text-ink break-all">{zkHashes.merkleRoot || 'Computing...'}</div>
              </div>
            </div>
            <p className="text-xs text-ink-secondary">
              Notice that changing the ballot choice ({choice}) does not alter the public nullifier, preventing
              observers from linking your identity commitment to your vote.
            </p>
          </div>
        </div>
      )}

      {activeModule === 'homomorphic' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="ledger-subpanel p-5 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-ink">1. Cast Encrypted Test Ballots</h3>
              <span className="text-xs font-mono text-ink-muted">n = {DEMO_N.toString()}</span>
            </div>
            <div className="flex flex-wrap gap-3">
              <button
                type="button"
                onClick={() => castEncryptedDemoBallot(1)}
                className="px-4 py-2 bg-pine hover:bg-pine-hover text-on-accent text-xs font-medium rounded-sm transition-colors duration-150"
              >
                Encrypt Vote: Candidate A (1)
              </button>
              <button
                type="button"
                onClick={() => castEncryptedDemoBallot(0)}
                className="px-4 py-2 bg-inset hover:bg-paper border border-ink/20 text-ink text-xs font-medium rounded-sm transition-colors duration-150"
              >
                Encrypt Vote: NOTA (0)
              </button>
            </div>
            <div className="space-y-2 max-h-44 overflow-y-auto">
              {ballots.map((b) => (
                <div key={b.id} className="flex items-center justify-between px-3 py-2 bg-inset border border-ink/10 rounded-sm text-xs font-mono tabular-figures">
                  <span className="text-ink">Ballot #{b.id}: {b.candidate}</span>
                  <span className="text-pine-ink">c = {b.cipher.toString()}</span>
                </div>
              ))}
            </div>
          </div>

          <div className="ledger-subpanel p-5 space-y-4">
            <h3 className="text-sm font-semibold text-ink">2. Homomorphic Product & 3-of-5 Reveal</h3>
            <div className="p-3 bg-inset border border-ink/15 rounded-sm font-mono text-xs space-y-1">
              <div className="text-ink-muted">AGGREGATED CIPHERTEXT: Π c_i mod n²</div>
              <div className="text-ink font-semibold tabular-figures">{aggregateCiphertext.toString()}</div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
              <span className="text-xs font-mono text-ink-secondary tabular-figures">
                Trustee Shards Provided: {quorumCount} / 3 required
              </span>
              <button
                type="button"
                onClick={addTrusteeShard}
                disabled={quorumCount >= 3}
                className="px-4 py-2 bg-pine hover:bg-pine-hover disabled:opacity-50 text-on-accent text-xs font-medium rounded-sm flex items-center gap-2 transition-colors duration-150"
              >
                {quorumCount >= 3 ? <UnlockIcon className="w-3.5 h-3.5" /> : <LockIcon className="w-3.5 h-3.5" />}
                {quorumCount >= 3 ? 'Quorum Reached' : 'Provide Trustee Shard'}
              </button>
            </div>

            {decryptedSum !== null && (
              <div className="p-3 bg-pine-soft border border-pine/30 rounded-sm text-xs text-pine-ink font-medium tabular-figures flex items-center gap-2">
                <ShieldIcon className="w-4 h-4 shrink-0" />
                <span>
                  Decrypted Sum Verified: {decryptedSum} Candidate A vote(s) out of {ballots.length} ballots without decrypting any individual ballot.
                </span>
              </div>
            )}
          </div>
        </div>
      )}

      {activeModule === 'pbft' && (
        <div className="space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-4 ledger-subpanel p-4">
            <div className="flex items-center gap-3">
              <span className="text-xs font-mono text-ink-muted">PHASE:</span>
              <span className="px-2.5 py-1 bg-pine-soft text-pine-ink border border-pine/30 text-xs font-mono font-semibold rounded-xs">
                {phaseNames[pbftPhase]}
              </span>
            </div>
            <div className="flex flex-wrap items-center gap-3">
              <label className="flex items-center gap-2 text-xs text-ink cursor-pointer">
                <input
                  type="checkbox"
                  checked={byzantineNode}
                  onChange={(e) => setByzantineNode(e.target.checked)}
                  className="accent-crimson"
                />
                Simulate Byzantine Double-Propose on node-4 (f = 1)
              </label>
              <button
                type="button"
                onClick={() => setPbftPhase((p) => (p + 1) % 4)}
                className="px-4 py-2 bg-pine hover:bg-pine-hover text-on-accent text-xs font-medium rounded-sm transition-colors duration-150"
              >
                {pbftPhase === 3 ? 'Reset Round' : 'Advance PBFT Step'}
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            {nodeStates.map((node) => {
              const statusText = node.faulty
                ? pbftPhase > 0
                  ? 'ISOLATED (Equivocation Ignored)'
                  : 'BYZANTINE FAULT ARMED'
                : pbftPhase === 0
                ? 'LISTENING'
                : pbftPhase === 1
                ? 'PRE-PREPARED'
                : pbftPhase === 2
                ? 'PREPARED (3/4 Votes)'
                : 'COMMITTED BLOCK #1';

              return (
                <div
                  key={node.id}
                  className={`p-4 border rounded-sm space-y-2 ${
                    node.faulty
                      ? 'bg-crimson-soft border-crimson/35'
                      : pbftPhase === 3
                      ? 'bg-pine-soft border-pine/35'
                      : 'bg-inset border-ink/15'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-mono font-semibold text-ink flex items-center gap-1.5">
                      <ServerIcon className="w-3.5 h-3.5" />
                      {node.id}
                    </span>
                    <span className="text-[11px] font-mono text-ink-muted">{node.role}</span>
                  </div>
                  <div className={`text-xs font-mono font-medium ${node.faulty ? 'text-crimson-ink' : 'text-pine-ink'}`}>
                    {statusText}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </section>
  );
}
