// frontend/src/components/BlockchainExplorer.jsx
// Real PostgreSQL-backed PBFT block chain & hash-linkage explorer (zero mock blocks)
import { useEffect, useState } from 'react';
import api from '../api/client.js';
import { AlertIcon, CheckIcon, CopyIcon, DatabaseIcon, LockIcon, ShieldIcon } from './Icons.jsx';
import { SkeletonCardList } from './Skeleton.jsx';

const shortHash = (h) => {
  if (!h || h === '0') return 'GENESIS';
  if (h.length <= 16) return h;
  return `${h.slice(0, 8)}...${h.slice(-6)}`;
};

export default function BlockchainExplorer() {
  const [blocks, setBlocks] = useState([]);
  const [dbState, setDbState] = useState('loading');
  const [selected, setSelected] = useState(null);
  const [summary, setSummary] = useState(null);
  const [copiedField, setCopiedField] = useState('');

  const copyValue = (key, val) => {
    if (!val) return;
    navigator.clipboard.writeText(val);
    setCopiedField(key);
    setTimeout(() => setCopiedField(''), 1800);
  };

  const [nullifierInput, setNullifierInput] = useState('');
  const [receipt, setReceipt] = useState(null);
  const [receiptErr, setReceiptErr] = useState('');
  const [checking, setChecking] = useState(false);

  useEffect(() => {
    let active = true;
    const load = async () => {
      try {
        const [blocksRes, summaryRes] = await Promise.all([
          api.get('/system/blocks?limit=12'),
          api.get('/system/ledger-summary')
        ]);
        if (!active) return;
        setDbState(blocksRes.data?.database || 'unreachable');
        const list = blocksRes.data?.blocks || [];
        setBlocks(list);
        setSelected(list[0] || null);
        setSummary(summaryRes.data || null);
      } catch {
        if (active) setDbState('unreachable');
      }
    };
    load();
    return () => {
      active = false;
    };
  }, []);

  const verifyNullifier = async (e) => {
    e.preventDefault();
    if (!nullifierInput.trim()) return;
    setChecking(true);
    setReceipt(null);
    setReceiptErr('');
    try {
      const res = await api.get(`/vote/verify/${encodeURIComponent(nullifierInput.trim())}`);
      setReceipt(res.data);
    } catch (err) {
      setReceiptErr(err.response?.data?.error || 'No ledger record matched that nullifier.');
    } finally {
      setChecking(false);
    }
  };

  const orderedAsc = [...blocks].reverse();

  return (
    <div className="space-y-6 sc-enter">
      <section className="ledger-panel p-6 md:p-8 space-y-6">
        <div className="flex flex-wrap items-start justify-between gap-4 border-b border-ink/12 pb-5">
          <div className="flex items-start gap-3">
            <div className="p-2.5 bg-pine-soft border border-pine/30 rounded-sm text-pine-ink">
              <DatabaseIcon className="w-5 h-5" />
            </div>
            <div>
              <h2 className="font-serif text-2xl font-semibold text-ink">Immutable Block Explorer</h2>
              <p className="text-xs font-mono text-ink-muted mt-0.5">
                PBFT FINALIZED HASH CHAIN &amp; MERKLE ROOT AUDIT
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2 text-xs font-mono">
            <span
              className={`px-2.5 py-1 rounded-xs border ${
                dbState === 'connected'
                  ? 'bg-pine-soft text-pine-ink border-pine/30'
                  : dbState === 'loading'
                  ? 'bg-stone text-ink-muted border-ink/15'
                  : 'bg-ochre-soft text-ochre-ink border-ochre/30'
              }`}
            >
              LEDGER: {dbState.toUpperCase()}
            </span>
          </div>
        </div>

        {/* Open hairline-divided summary strip (no nested card chrome) */}
        <div className="grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-ink/10 border-y border-ink/10 py-1">
          <div className="py-3 px-4 first:pl-0">
            <div className="text-[11px] font-mono text-ink-muted">BLOCK HEIGHT</div>
            <div className="text-2xl font-mono font-semibold text-ink tabular-figures mt-1">
              {summary?.blockHeight ?? '--'}
            </div>
          </div>
          <div className="py-3 px-4">
            <div className="text-[11px] font-mono text-ink-muted">ACTIVE DIRECTIVES</div>
            <div className="text-2xl font-mono font-semibold text-cyanledger-ink tabular-figures mt-1">
              {summary?.activeElections ?? '--'}
            </div>
          </div>
          <div className="py-3 px-4">
            <div className="text-[11px] font-mono text-ink-muted">MINED BALLOTS</div>
            <div className="text-2xl font-mono font-semibold text-pine-ink tabular-figures mt-1">
              {summary?.minedVotes ?? '--'}
            </div>
          </div>
          <div className="py-3 px-4">
            <div className="text-[11px] font-mono text-ink-muted">PENDING MEMPOOL</div>
            <div className="text-2xl font-mono font-semibold text-ink tabular-figures mt-1">
              {summary?.pendingVotes ?? '--'}
            </div>
          </div>
        </div>

        {/* Procedural SVG Chain Linkage Visualization */}
        {dbState === 'loading' ? (
          <SkeletonCardList count={2} />
        ) : dbState === 'unreachable' ? (
          <div className="ledger-subpanel p-6 border-ochre/30 bg-ochre-soft/40 flex flex-col sm:flex-row items-start sm:items-center gap-4">
            <AlertIcon className="w-5 h-5 text-ochre-ink shrink-0" />
            <div className="space-y-1">
              <div className="text-sm font-semibold text-ink">PostgreSQL ledger is currently unreachable</div>
              <p className="text-xs text-ink-secondary leading-relaxed">
                No fabricated or cached blocks are displayed. Once PostgreSQL is connected, finalized PBFT blocks,
                parent-hash links, and Merkle roots render here automatically.
              </p>
            </div>
          </div>
        ) : blocks.length === 0 ? (
          <div className="ledger-subpanel p-8 text-center space-y-2">
            <ShieldIcon className="w-8 h-8 mx-auto text-ink-muted" />
            <div className="text-sm font-semibold text-ink">Genesis state awaiting first block</div>
            <p className="text-xs text-ink-secondary">
              Database is connected. Once the first ballot batch reaches PBFT quorum, block #0 will appear here.
            </p>
          </div>
        ) : (
          <div className="space-y-5">
            <div className="ledger-subpanel p-4 overflow-x-auto">
              <svg
                viewBox={`0 0 ${Math.max(560, orderedAsc.length * 168)} 124`}
                className="w-full min-w-[520px] h-32"
                role="img"
                aria-label="PBFT block hash linkage chain"
              >
                {orderedAsc.map((blk, i) => {
                  const x = i * 168 + 12;
                  const isSel = selected?.index === blk.index;
                  const nextX = x + 168;
                  return (
                    <g key={blk.index}>
                      {i < orderedAsc.length - 1 && (
                        <>
                          <line
                            x1={x + 136}
                            y1={62}
                            x2={nextX}
                            y2={62}
                            stroke="rgb(var(--sc-cyan-ink))"
                            strokeWidth="1.5"
                            strokeOpacity="0.65"
                          />
                          <polygon
                            points={`${nextX - 6},58 ${nextX},62 ${nextX - 6},66`}
                            fill="rgb(var(--sc-cyan-ink))"
                          />
                        </>
                      )}
                      <rect
                        x={x}
                        y={20}
                        width={136}
                        height={84}
                        rx="3"
                        fill="rgb(var(--sc-inset))"
                        stroke={isSel ? 'rgb(var(--sc-cyan-ink))' : 'rgb(var(--sc-blue-ink))'}
                        strokeWidth={isSel ? '1.8' : '1'}
                        strokeOpacity={isSel ? '1' : '0.45'}
                        style={{ cursor: 'pointer' }}
                        onClick={() => setSelected(blk)}
                      />
                      <text
                        x={x + 12}
                        y={40}
                        fill="rgb(var(--sc-cyan-ink))"
                        fontSize="10"
                        fontFamily="IBM Plex Mono, monospace"
                        fontWeight="600"
                      >
                        BLOCK #{blk.index}
                      </text>
                      <text
                        x={x + 12}
                        y={58}
                        fill="rgb(var(--sc-ink))"
                        fontSize="9"
                        fontFamily="IBM Plex Mono, monospace"
                      >
                        {shortHash(blk.hash)}
                      </text>
                      <text
                        x={x + 12}
                        y={74}
                        fill="rgb(var(--sc-ink-muted))"
                        fontSize="8.5"
                        fontFamily="IBM Plex Mono, monospace"
                      >
                        PREV: {shortHash(blk.previousHash)}
                      </text>
                      <text
                        x={x + 12}
                        y={92}
                        fill="rgb(var(--sc-blue-ink))"
                        fontSize="8.5"
                        fontFamily="IBM Plex Mono, monospace"
                      >
                        {blk.txCount} BALLOT(S)
                      </text>
                    </g>
                  );
                })}
              </svg>
            </div>

            {selected && (
              <div className="ledger-subpanel p-5 space-y-3 border-cyanledger/30">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-ink/10 pb-3">
                  <span className="text-sm font-mono font-semibold text-cyanledger-ink">
                    BLOCK #{selected.index} DETAILS
                  </span>
                  <span className="text-xs font-mono text-pine-ink inline-flex items-center gap-1.5">
                    <CheckIcon className="w-3.5 h-3.5" />
                    FINALIZED
                  </span>
                </div>
                <details open className="group">
                  <summary className="cursor-pointer text-xs font-mono text-ink-secondary mb-3 select-none">
                    Technical Block Evidence (Expand / Collapse)
                  </summary>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs font-mono">
                    <div className="p-3 bg-inset border border-ink/12 rounded-xs space-y-1.5">
                      <div className="flex items-center justify-between gap-2 text-ink-muted">
                        <span>BLOCK HASH</span>
                        <button
                          type="button"
                          onClick={() => copyValue('hash', selected.hash)}
                          aria-label="Copy full block hash"
                          className="inline-flex items-center gap-1 text-pine-ink hover:underline"
                        >
                          {copiedField === 'hash' ? <CheckIcon className="w-3.5 h-3.5" /> : <CopyIcon className="w-3.5 h-3.5" />}
                          <span>{copiedField === 'hash' ? 'Copied' : 'Copy'}</span>
                        </button>
                      </div>
                      <div className="text-ink break-all">{selected.hash}</div>
                    </div>
                    <div className="p-3 bg-inset border border-ink/12 rounded-xs space-y-1.5">
                      <div className="flex items-center justify-between gap-2 text-ink-muted">
                        <span>PREVIOUS HASH</span>
                        <button
                          type="button"
                          onClick={() => copyValue('prev', selected.previousHash)}
                          aria-label="Copy previous block hash"
                          className="inline-flex items-center gap-1 text-pine-ink hover:underline"
                        >
                          {copiedField === 'prev' ? <CheckIcon className="w-3.5 h-3.5" /> : <CopyIcon className="w-3.5 h-3.5" />}
                          <span>{copiedField === 'prev' ? 'Copied' : 'Copy'}</span>
                        </button>
                      </div>
                      <div className="text-ink break-all">{selected.previousHash}</div>
                    </div>
                    <div className="p-3 bg-inset border border-ink/12 rounded-xs space-y-1.5">
                      <div className="flex items-center justify-between gap-2 text-ink-muted">
                        <span>MERKLE ROOT</span>
                        <button
                          type="button"
                          onClick={() => copyValue('merkle', selected.merkleRoot)}
                          aria-label="Copy Merkle root"
                          className="inline-flex items-center gap-1 text-pine-ink hover:underline"
                        >
                          {copiedField === 'merkle' ? <CheckIcon className="w-3.5 h-3.5" /> : <CopyIcon className="w-3.5 h-3.5" />}
                          <span>{copiedField === 'merkle' ? 'Copied' : 'Copy'}</span>
                        </button>
                      </div>
                      <div className="text-cyanledger-ink break-all">{selected.merkleRoot}</div>
                    </div>
                    <div className="p-3 bg-inset border border-ink/12 rounded-xs space-y-1">
                      <div className="text-ink-muted">NONCE / BALLOTS / TIMESTAMP (UTC)</div>
                      <div className="text-ink tabular-figures">
                        {selected.nonce} / {selected.txCount} / {new Date(selected.timestamp).toISOString()}
                      </div>
                    </div>
                  </div>
                </details>
              </div>
            )}
          </div>
        )}
      </section>

      {/* Independent Nullifier Inclusion Verification */}
      <section className="ledger-panel p-6 md:p-8 space-y-4">
        <div className="flex items-center gap-2.5">
          <LockIcon className="w-4 h-4 text-cyanledger-ink" />
          <h3 className="text-base font-semibold text-ink">Verify Ballot Inclusion by Nullifier</h3>
        </div>
        <p className="text-xs text-ink-secondary">
          Check whether a ballot nullifier is Submitted, Pending in mempool, or Confirmed inside a finalized block.
          Candidate choice and voter identity are never returned by this lookup.
        </p>

        <form onSubmit={verifyNullifier} className="flex flex-col sm:flex-row gap-3">
          <input
            type="text"
            aria-label="Ballot nullifier hash"
            value={nullifierInput}
            onChange={(e) => setNullifierInput(e.target.value)}
            placeholder="Paste zero-knowledge nullifier hash"
            className="flex-1 px-3 py-2.5 bg-paper border border-ink/20 focus:border-pine rounded-sm text-xs font-mono text-ink"
          />
          <button
            type="submit"
            disabled={checking || !nullifierInput.trim()}
            className="px-5 py-2.5 bg-pine hover:bg-pine-hover text-on-accent rounded-sm text-xs font-medium disabled:opacity-50"
          >
            {checking ? 'Verifying...' : 'Verify Status'}
          </button>
        </form>

        {receiptErr && (
          <div className="p-3.5 bg-crimson-soft border border-crimson/35 text-crimson-ink text-xs rounded-sm flex items-center gap-2" role="alert">
            <AlertIcon className="w-4 h-4 shrink-0" />
            <span>{receiptErr}</span>
          </div>
        )}

        {receipt && (
          <div className="p-4 bg-pine-soft border border-pine/30 rounded-sm text-xs font-mono grid grid-cols-1 sm:grid-cols-3 gap-2 text-pine-ink">
            <div>STATE: {receipt.status === 'MINED' ? 'CONFIRMED' : receipt.status}</div>
            <div>BLOCK: {receipt.blockIndex ?? 'MEMPOOL'}</div>
            <div className="truncate">DIRECTIVE: {receipt.electionId}</div>
          </div>
        )}
      </section>
    </div>
  );
}
