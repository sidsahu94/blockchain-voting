// frontend/src/components/AdminCommandCenter.jsx
import { useEffect, useState } from 'react';
import api from '../api/client.js';
import AIPamphletScanner from './AIPamphletScanner.jsx';
import {
  AlertIcon,
  CheckIcon,
  CopyIcon,
  DatabaseIcon,
  LockIcon,
  PlayIcon,
  PlusIcon,
  ServerIcon,
  SettingsIcon,
  ShieldIcon,
  TrashIcon,
  UploadIcon,
  UserIcon
} from './Icons.jsx';
import { SkeletonCardList } from './Skeleton.jsx';

export default function AdminCommandCenter() {
  const [elections, setElections] = useState([]);
  const [isLoading, setIsLoading] = useState(true);
  const [isMining, setIsMining] = useState(false);
  const [isDeploying, setIsDeploying] = useState(false);
  const [activeTab, setActiveTab] = useState('MANUAL');

  const [electionTitle, setElectionTitle] = useState('');
  const [electionType, setElectionType] = useState('STANDARD');
  const [candidates, setCandidates] = useState([]);
  const [newCandidate, setNewCandidate] = useState({ name: '', role: '', desc: '', photo: '' });

  const [createdShards, setCreatedShards] = useState(null);
  const [copiedShardIdx, setCopiedShardIdx] = useState(null);
  const [actionMessage, setActionMessage] = useState({ type: '', text: '' });

  const fetchElections = async () => {
    try {
      setIsLoading(true);
      const res = await api.get('/elections');
      setElections(res.data);
    } catch (err) {
      console.error('Failed to fetch elections:', err);
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    fetchElections();
  }, []);

  const handleAddCandidate = () => {
    if (!newCandidate.name || !newCandidate.role) return;
    setCandidates([...candidates, { ...newCandidate, id: Date.now().toString() }]);
    setNewCandidate({ name: '', role: '', desc: '', photo: '' });
  };

  const handleAIExtractedCandidate = (aiData) => {
    setCandidates([
      ...candidates,
      { ...aiData, id: Date.now().toString(), role: aiData.position, desc: aiData.experience }
    ]);
  };

  const handleRemoveCandidate = (id) => setCandidates(candidates.filter((c) => c.id !== id));

  const deployElection = async () => {
    if (!electionTitle || candidates.length === 0) return;
    setIsDeploying(true);
    setActionMessage({ type: '', text: '' });

    try {
      const res = await api.post('/elections', {
        title: electionTitle,
        type: electionType,
        candidates
      });

      if (res.data?.trusteeShards) {
        setCreatedShards(res.data.trusteeShards);
      }

      setElectionTitle('');
      setCandidates([]);
      await fetchElections();
      setActionMessage({
        type: 'success',
        text: 'Smart election deployed with Paillier homomorphic encryption and 3-of-5 Shamir trustee shards.'
      });
    } catch (err) {
      console.error(err);
      setActionMessage({ type: 'error', text: err.response?.data?.error || 'Failed to deploy election.' });
    } finally {
      setIsDeploying(false);
    }
  };

  const closeElection = async (id) => {
    if (!window.confirm('Closing a directive is irreversible and stops all further ballot submissions. Continue?')) {
      return;
    }
    try {
      await api.patch(`/elections/${id}/close`);
      await fetchElections();
      setActionMessage({
        type: 'success',
        text: 'Directive closed. Proceed to Tally Explorer for the threshold decryption ceremony.'
      });
    } catch (err) {
      setActionMessage({ type: 'error', text: err.response?.data?.error || 'Failed to close directive.' });
    }
  };

  const triggerConsensus = async () => {
    setIsMining(true);
    setActionMessage({ type: '', text: '' });

    try {
      const res = await api.post('/admin/mine');
      setActionMessage({
        type: 'success',
        text: `Consensus achieved: Block #${res.data.proposedBlockIndex} mined with ${res.data.transactionsIncluded} votes.`
      });
      await fetchElections();
    } catch (err) {
      setActionMessage({
        type: 'error',
        text: err.response?.data?.error || 'PBFT consensus execution failed.'
      });
    } finally {
      setIsMining(false);
    }
  };

  const copyShard = (shard, index) => {
    navigator.clipboard.writeText(shard);
    setCopiedShardIdx(index);
    setTimeout(() => setCopiedShardIdx(null), 2000);
  };

  return (
    <div className="space-y-6">
      {/* Asymmetric Operational Control Strip (avoids 3-up feature card row) */}
      <section className="ledger-panel p-6 flex flex-col md:flex-row md:items-center justify-between gap-6">
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-6 flex-1">
          <div className="flex items-start gap-3">
            <div className="p-2.5 bg-pine-soft border border-pine/25 rounded-sm text-pine">
              <ServerIcon className="w-5 h-5" />
            </div>
            <div>
              <div className="text-xs font-mono text-ink-muted">PBFT CLUSTER</div>
              <div className="text-sm font-semibold text-ink">Consensus Round Ready</div>
            </div>
          </div>

          <div className="flex items-start gap-3">
            <div className="p-2.5 bg-stone border border-ink/15 rounded-sm text-ink-secondary">
              <DatabaseIcon className="w-5 h-5" />
            </div>
            <div>
              <div className="text-xs font-mono text-ink-muted">CRYPTOGRAPHIC LEDGER</div>
              <div className="text-sm font-semibold text-ink">Groth16 Merkle-20 / Paillier</div>
            </div>
          </div>
        </div>

        <button
          type="button"
          onClick={triggerConsensus}
          disabled={isMining}
          className="px-5 py-2.5 bg-pine hover:bg-pine-hover text-on-accent rounded-sm text-xs font-medium flex items-center justify-center gap-2 disabled:opacity-50 transition-colors duration-150 shrink-0"
        >
          <PlayIcon className="w-4 h-4" />
          <span>{isMining ? 'Mining Block...' : 'Force PBFT Finality'}</span>
        </button>
      </section>

      {actionMessage.text && (
        <div
          role="status"
          className={`p-4 rounded-sm border text-xs font-medium flex items-center gap-2.5 ${
            actionMessage.type === 'error'
              ? 'bg-crimson-soft border-crimson/35 text-crimson-ink'
              : 'bg-pine-soft border-pine/35 text-pine-ink'
          }`}
        >
          {actionMessage.type === 'error' ? (
            <AlertIcon className="w-4 h-4 shrink-0" />
          ) : (
            <CheckIcon className="w-4 h-4 shrink-0" />
          )}
          <span>{actionMessage.text}</span>
        </div>
      )}

      {createdShards && (
        <section className="ledger-panel p-6 space-y-4 border-pine/40">
          <div className="flex items-center justify-between border-b border-ink/10 pb-3">
            <h2 className="text-sm font-semibold text-ink flex items-center gap-2">
              <LockIcon className="w-4 h-4 text-pine" />
              Election Trustee Shards Generated (3-of-5 Quorum)
            </h2>
            <button
              type="button"
              onClick={() => setCreatedShards(null)}
              className="text-xs font-medium px-3 py-1 bg-stone hover:bg-ink/10 border border-ink/15 rounded-sm text-ink"
            >
              Dismiss
            </button>
          </div>
          <p className="text-xs text-ink-secondary leading-relaxed">
            Distribute these 5 Shamir fragments to independent election trustees. Any 3 shards are required to
            reconstruct the decryption key in the Tally Explorer.
          </p>
          <div className="space-y-2">
            {createdShards.map((shard, idx) => (
              <div key={idx} className="flex items-center gap-3 bg-stone p-2.5 rounded-sm border border-ink/15">
                <span className="text-[11px] font-mono font-semibold text-pine-ink px-2 py-0.5 bg-pine-soft border border-pine/25 rounded-xs">
                  SHARD {idx + 1}
                </span>
                <input
                  type="text"
                  readOnly
                  aria-label={`Trustee shard ${idx + 1}`}
                  value={shard}
                  className="flex-1 bg-transparent text-xs font-mono text-ink outline-none truncate"
                />
                <button
                  type="button"
                  aria-label={`Copy shard ${idx + 1}`}
                  onClick={() => copyShard(shard, idx)}
                  className="p-1.5 bg-inset hover:bg-paper border border-ink/15 rounded-sm text-ink"
                >
                  {copiedShardIdx === idx ? (
                    <CheckIcon className="w-4 h-4 text-pine" />
                  ) : (
                    <CopyIcon className="w-4 h-4" />
                  )}
                </button>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Deployment Form */}
      <section className="ledger-panel p-6 md:p-8 space-y-6">
        <div className="flex items-center gap-2.5 border-b border-ink/10 pb-4">
          <UploadIcon className="w-5 h-5 text-pine" />
          <h2 className="text-lg font-semibold text-ink">Deploy Smart Directive</h2>
        </div>

        <div className="grid grid-cols-1 xl:grid-cols-2 gap-8">
          <div className="space-y-5">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label htmlFor="directive-title" className="block text-xs font-medium text-ink-secondary mb-1.5">
                  Directive Title
                </label>
                <input
                  id="directive-title"
                  value={electionTitle}
                  onChange={(e) => setElectionTitle(e.target.value)}
                  placeholder="General Council 2026"
                  className="w-full px-3 py-2.5 bg-paper border border-ink/20 focus:border-pine rounded-sm text-sm text-ink"
                />
              </div>
              <div>
                <label htmlFor="directive-type" className="block text-xs font-medium text-ink-secondary mb-1.5">
                  Directive Type
                </label>
                <select
                  id="directive-type"
                  value={electionType}
                  onChange={(e) => setElectionType(e.target.value)}
                  className="w-full px-3 py-2.5 bg-paper border border-ink/20 focus:border-pine rounded-sm text-sm text-ink"
                >
                  <option value="STANDARD">Standard (80% NOTA Rule)</option>
                  <option value="RECALL">Right to Recall (70% Threshold)</option>
                </select>
              </div>
            </div>

            <div className="ledger-subpanel overflow-hidden">
              <div className="flex border-b border-ink/15 bg-inset">
                <button
                  type="button"
                  onClick={() => setActiveTab('MANUAL')}
                  className={`flex-1 py-2.5 text-xs font-medium transition-colors duration-150 ${
                    activeTab === 'MANUAL'
                      ? 'bg-pine text-on-accent'
                      : 'text-ink-secondary hover:text-ink'
                  }`}
                >
                  Manual Entry
                </button>
                <button
                  type="button"
                  onClick={() => setActiveTab('AI')}
                  className={`flex-1 py-2.5 text-xs font-medium transition-colors duration-150 ${
                    activeTab === 'AI'
                      ? 'bg-pine text-on-accent'
                      : 'text-ink-secondary hover:text-ink'
                  }`}
                >
                  OCR Pamphlet Scan
                </button>
              </div>

              <div className="p-5">
                {activeTab === 'MANUAL' ? (
                  <div className="space-y-3.5">
                    <input
                      aria-label="Candidate full name"
                      value={newCandidate.name}
                      onChange={(e) => setNewCandidate({ ...newCandidate, name: e.target.value })}
                      placeholder="Candidate Full Name"
                      className="w-full px-3 py-2 bg-inset border border-ink/20 focus:border-pine rounded-sm text-sm text-ink"
                    />
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <input
                        aria-label="Candidate role"
                        value={newCandidate.role}
                        onChange={(e) => setNewCandidate({ ...newCandidate, role: e.target.value })}
                        placeholder="Position / Role"
                        className="w-full px-3 py-2 bg-inset border border-ink/20 focus:border-pine rounded-sm text-sm text-ink"
                      />
                      <input
                        aria-label="Candidate photo URL"
                        value={newCandidate.photo}
                        onChange={(e) => setNewCandidate({ ...newCandidate, photo: e.target.value })}
                        placeholder="Photo URL (https://...)"
                        className="w-full px-3 py-2 bg-inset border border-ink/20 focus:border-pine rounded-sm text-xs font-mono text-ink"
                      />
                    </div>
                    <textarea
                      aria-label="Platform summary"
                      value={newCandidate.desc}
                      onChange={(e) => setNewCandidate({ ...newCandidate, desc: e.target.value })}
                      placeholder="Brief platform description..."
                      rows="2"
                      className="w-full px-3 py-2 bg-inset border border-ink/20 focus:border-pine rounded-sm text-sm text-ink resize-none"
                    />
                    <button
                      type="button"
                      onClick={handleAddCandidate}
                      className="w-full py-2.5 bg-inset hover:bg-pine hover:text-on-accent border border-ink/25 rounded-sm text-xs font-medium text-ink flex items-center justify-center gap-2 transition-colors duration-150"
                    >
                      <PlusIcon className="w-4 h-4" />
                      Append Candidate to Staging
                    </button>
                  </div>
                ) : (
                  <AIPamphletScanner onDataExtracted={handleAIExtractedCandidate} />
                )}
              </div>
            </div>
          </div>

          <div className="flex flex-col justify-between space-y-4">
            <div className="space-y-2 flex-1 flex flex-col">
              <div className="text-xs font-mono text-ink-muted tabular-figures">
                CRYPTOGRAPHIC STAGING ({candidates.length} PROFILES)
              </div>
              <div className="flex-1 ledger-subpanel p-4 min-h-[240px] max-h-[360px] overflow-y-auto space-y-2.5">
                {candidates.length === 0 ? (
                  <div className="h-full min-h-[200px] flex flex-col items-center justify-center text-ink-muted text-xs font-mono">
                    <UserIcon className="w-8 h-8 mb-2 opacity-60" />
                    <span>Awaiting candidate dossiers.</span>
                  </div>
                ) : (
                  candidates.map((c) => (
                    <div
                      key={c.id}
                      className="flex items-center justify-between p-3 bg-inset rounded-sm border border-ink/15"
                    >
                      <div className="flex items-center gap-3">
                        {c.photo ? (
                          <img src={c.photo} alt={c.name} className="w-10 h-10 rounded-sm object-cover border border-ink/20" />
                        ) : (
                          <div className="w-10 h-10 rounded-sm bg-stone border border-ink/20 flex items-center justify-center">
                            <span className="text-xs font-mono font-semibold text-pine-ink">{c.name.charAt(0)}</span>
                          </div>
                        )}
                        <div>
                          <div className="text-sm font-semibold text-ink">{c.name}</div>
                          <div className="text-xs font-mono text-ink-secondary">{c.role}</div>
                        </div>
                      </div>
                      <button
                        type="button"
                        aria-label={`Remove ${c.name}`}
                        onClick={() => handleRemoveCandidate(c.id)}
                        className="p-2 text-crimson-ink hover:bg-crimson-soft rounded-sm border border-transparent hover:border-crimson/25 transition-colors duration-150"
                      >
                        <TrashIcon className="w-4 h-4" />
                      </button>
                    </div>
                  ))
                )}
              </div>
            </div>

            <button
              type="button"
              onClick={deployElection}
              disabled={isDeploying || !electionTitle || candidates.length === 0}
              className="w-full py-3 bg-pine hover:bg-pine-hover text-on-accent rounded-sm font-medium text-sm disabled:opacity-50 flex items-center justify-center gap-2 transition-colors duration-150"
            >
              <ShieldIcon className="w-4 h-4" />
              <span>{isDeploying ? 'Anchoring to Network...' : 'Deploy Smart Directive'}</span>
            </button>
          </div>
        </div>
      </section>

      {/* Directive Lifecycle Management */}
      <section className="ledger-panel p-6 md:p-8 space-y-5">
        <div className="flex items-center gap-2.5 border-b border-ink/10 pb-4">
          <SettingsIcon className="w-5 h-5 text-pine" />
          <h2 className="text-lg font-semibold text-ink">Directive Lifecycle Management</h2>
        </div>

        {isLoading ? (
          <SkeletonCardList count={3} />
        ) : elections.length === 0 ? (
          <p className="text-xs text-ink-muted font-mono">No directives deployed yet.</p>
        ) : (
          <div className="divide-y divide-ink/10 border border-ink/15 rounded-sm bg-inset">
            {elections.map((elec) => (
              <div
                key={elec.id}
                className="flex flex-col sm:flex-row items-start sm:items-center justify-between p-4 gap-4"
              >
                <div>
                  <h3 className="font-semibold text-ink text-sm">{elec.title}</h3>
                  <div className="flex items-center gap-2.5 mt-1 text-xs font-mono text-ink-muted">
                    <span>ID: {elec.id.substring(0, 8)}</span>
                    <span>/</span>
                    <span>{elec.election_type}</span>
                  </div>
                </div>

                <div className="flex items-center gap-3">
                  <span
                    className={`text-[11px] font-mono px-2.5 py-0.5 rounded-xs border ${
                      elec.status === 'ACTIVE'
                        ? 'bg-pine-soft text-pine-ink border-pine/30'
                        : elec.status === 'CLOSED'
                        ? 'bg-ochre-soft text-ochre-ink border-ochre/30'
                        : 'bg-stone text-ink-secondary border-ink/20'
                    }`}
                  >
                    {elec.status}
                  </span>

                  {elec.status === 'ACTIVE' && (
                    <button
                      type="button"
                      onClick={() => closeElection(elec.id)}
                      className="px-3 py-1.5 bg-crimson-soft hover:bg-crimson hover:text-on-accent text-crimson-ink border border-crimson/35 rounded-sm text-xs font-medium transition-colors duration-150"
                    >
                      Close Directive
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
