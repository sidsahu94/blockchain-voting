// frontend/src/components/TallyExplorer.jsx
import { useState, useEffect, useContext } from 'react';
import api from '../api/client.js';
import { AuthContext } from '../context/AuthContext.jsx';
import { AlertIcon, ChartIcon, CheckIcon, DownloadIcon, LockIcon, ShieldIcon, UnlockIcon } from './Icons.jsx';
import { SkeletonCardList, SkeletonLine } from './Skeleton.jsx';

export default function TallyExplorer() {
  const { user } = useContext(AuthContext);
  const [elections, setElections] = useState([]);
  const [isLoadingList, setIsLoadingList] = useState(true);
  const [selectedElection, setSelectedElection] = useState(null);
  const [tallyData, setTallyData] = useState(null);
  const [isLoadingTally, setIsLoadingTally] = useState(false);

  const [isDecrypting, setIsDecrypting] = useState(false);
  const [finalStatus, setFinalStatus] = useState(null);
  const [decryptedResults, setDecryptedResults] = useState(null);

  const [showCeremony, setShowCeremony] = useState(false);
  const [keyFragments, setKeyFragments] = useState(['', '', '']);
  const [ceremonyError, setCeremonyError] = useState('');

  // Ballot Receipt Verification State
  const [receiptHash, setReceiptHash] = useState('');
  const [receiptResult, setReceiptResult] = useState(null);
  const [receiptError, setReceiptError] = useState('');
  const [isVerifyingReceipt, setIsVerifyingReceipt] = useState(false);

  useEffect(() => {
    let active = true;
    const fetchElections = async () => {
      try {
        setIsLoadingList(true);
        const res = await api.get('/elections');
        if (active) {
          setElections(res.data.filter((e) => e.status !== 'ACTIVE' && e.status !== 'PENDING'));
        }
      } catch (err) {
        console.error('Failed to fetch elections', err);
      } finally {
        if (active) setIsLoadingList(false);
      }
    };
    fetchElections();
    return () => {
      active = false;
    };
  }, []);

  const fetchEncryptedTally = async (election) => {
    setSelectedElection(election);
    setTallyData(null);
    setDecryptedResults(null);
    setFinalStatus(election.status);
    setShowCeremony(false);
    setCeremonyError('');
    setKeyFragments(['', '', '']);
    setIsLoadingTally(true);

    try {
      const res = await api.get(`/tally/${election.id}`);
      setTallyData(res.data);

      if (election.status !== 'CLOSED') {
        setDecryptedResults(election.final_tally ? JSON.parse(election.final_tally) : {});
      }
    } catch (err) {
      console.error('Failed to fetch tally data', err);
    } finally {
      setIsLoadingTally(false);
    }
  };

  const executeFinalization = async () => {
    setIsDecrypting(true);
    setCeremonyError('');
    try {
      const res = await api.post(`/tally/${selectedElection.id}/execute-ceremony`, {
        keyShares: keyFragments.filter((k) => k.trim() !== '')
      });

      setFinalStatus(res.data.finalStatus);
      setDecryptedResults(res.data.decryptedResults);
      setShowCeremony(false);
      setElections(
        elections.map((e) => (e.id === selectedElection.id ? { ...e, status: res.data.finalStatus } : e))
      );
    } catch (err) {
      console.error(err);
      setCeremonyError(err.response?.data?.error || 'Threshold decryption failed. Invalid trustee shards.');
    } finally {
      setIsDecrypting(false);
    }
  };

  const calculateTotal = (results) => Object.values(results).reduce((a, b) => a + Number(b), 0);

  const exportAuditJson = () => {
    if (!selectedElection || !tallyData) return;
    const artifact = {
      schema: 'securechain-tally-audit-v1',
      exportedAt: new Date().toISOString(),
      electionId: selectedElection.id,
      title: selectedElection.title,
      electionType: selectedElection.election_type,
      finalStatus,
      totalMinedVotes: tallyData.totalMinedVotes ?? null,
      encryptedTotal: tallyData.encryptedTotal || null,
      decryptedResults: decryptedResults || null
    };
    const blob = new Blob([JSON.stringify(artifact, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `securechain_audit_${selectedElection.id.substring(0, 8)}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const verifyBallotReceipt = async (e) => {
    e.preventDefault();
    if (!receiptHash.trim()) return;
    setIsVerifyingReceipt(true);
    setReceiptResult(null);
    setReceiptError('');
    try {
      const res = await api.get(`/vote/verify/${encodeURIComponent(receiptHash.trim())}`);
      setReceiptResult(res.data);
    } catch (err) {
      setReceiptError(err.response?.data?.error || 'Could not locate nullifier on ledger.');
    } finally {
      setIsVerifyingReceipt(false);
    }
  };

  return (
    <section className="ledger-panel p-6 md:p-8 space-y-6">
      <div className="flex items-center gap-3 border-b border-ink/10 pb-5">
        <div className="p-2.5 bg-pine-soft border border-pine/25 rounded-sm text-pine">
          <ChartIcon className="w-5 h-5" />
        </div>
        <div>
          <h2 className="font-serif text-2xl font-semibold text-ink">Public Tally Explorer</h2>
          <p className="text-xs font-mono text-ink-muted">
            VERIFIABLE PAILLIER HOMOMORPHIC AGGREGATION
          </p>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 items-start">
        {/* Left Column: Closed Elections */}
        <div className="space-y-3">
          <h3 className="text-xs font-mono font-semibold text-ink-muted uppercase">
            Closed & Auditable Directives
          </h3>
          <div className="max-h-[460px] overflow-y-auto space-y-2.5">
            {isLoadingList ? (
              <SkeletonCardList count={3} />
            ) : elections.length === 0 ? (
              <p className="text-xs text-ink-muted font-mono">
                No closed directives available for tallying.
              </p>
            ) : (
              elections.map((e) => (
                <button
                  key={e.id}
                  type="button"
                  onClick={() => fetchEncryptedTally(e)}
                  className={`w-full text-left p-4 rounded-sm border transition-colors duration-150 ${
                    selectedElection?.id === e.id
                      ? 'bg-pine-soft border-pine'
                      : 'bg-inset border-ink/15 hover:bg-stone'
                  }`}
                >
                  <div className="font-semibold text-ink text-sm">{e.title}</div>
                  <div className="flex justify-between items-center mt-2 gap-2">
                    <span className="text-[11px] text-ink-muted font-mono">
                      ID: {e.id.substring(0, 8)}
                    </span>
                    <span
                      className={`text-[11px] font-mono px-2 py-0.5 rounded-xs border ${
                        e.status === 'CLOSED'
                          ? 'bg-ochre-soft text-ochre-ink border-ochre/30'
                          : e.status.includes('NULLIFIED') || e.status.includes('FAILED')
                          ? 'bg-crimson-soft text-crimson-ink border-crimson/30'
                          : 'bg-pine-soft text-pine-ink border-pine/30'
                      }`}
                    >
                      {e.status}
                    </span>
                  </div>
                </button>
              ))
            )}
          </div>
        </div>

        {/* Right Column: Decryption Ceremony & Tally Results */}
        <div className="lg:col-span-2 ledger-subpanel p-6 min-h-[380px] flex flex-col justify-center">
          {!selectedElection ? (
            <div className="text-center text-ink-muted space-y-2 py-12">
              <ShieldIcon className="w-8 h-8 mx-auto opacity-50" />
              <p className="text-sm font-medium text-ink-secondary">
                Select a closed directive to audit encrypted aggregates.
              </p>
            </div>
          ) : isLoadingTally ? (
            <div className="space-y-4">
              <SkeletonLine className="h-4 w-48" />
              <SkeletonLine className="h-24 w-full" />
              <SkeletonLine className="h-10 w-full" />
            </div>
          ) : tallyData ? (
            <div className="space-y-6">
              <div className="space-y-2">
                <h3 className="text-xs font-mono font-semibold text-ink-muted uppercase flex items-center gap-2">
                  <LockIcon className="w-3.5 h-3.5 text-pine" />
                  Homomorphic Encrypted Sum
                </h3>
                <div className="bg-inset p-4 rounded-sm border border-ink/15 font-mono text-xs text-ink break-all max-h-28 overflow-y-auto">
                  {tallyData.encryptedTotal || 'No encrypted tallies recorded for this election.'}
                </div>
                <p className="text-xs text-ink-secondary">
                  Aggregated ciphertext computed via modular multiplication under the Paillier public modulus.
                </p>
              </div>

              {finalStatus === 'CLOSED' ? (
                <div>
                  {user?.role === 'admin' ? (
                    showCeremony ? (
                      <div className="bg-inset border border-ink/20 p-5 rounded-sm space-y-4">
                        <h4 className="text-sm font-semibold text-ink flex items-center gap-2">
                          <UnlockIcon className="w-4 h-4 text-pine" />
                          Threshold Decryption Ceremony (3-of-5 Quorum)
                        </h4>
                        <p className="text-xs text-ink-secondary">
                          Provide 3 trustee Shamir shards to reconstruct the election key in volatile memory.
                        </p>

                        {ceremonyError && (
                          <div className="p-3 bg-crimson-soft border border-crimson/30 text-crimson-ink text-xs rounded-sm flex items-center gap-2" role="alert">
                            <AlertIcon className="w-4 h-4 shrink-0" />
                            <span>{ceremonyError}</span>
                          </div>
                        )}

                        <div className="space-y-2.5">
                          {[0, 1, 2].map((index) => (
                            <input
                              key={index}
                              type="password"
                              aria-label={`Trustee Shard ${index + 1}`}
                              placeholder={`Trustee Shard ${index + 1} (Hex)`}
                              value={keyFragments[index]}
                              onChange={(e) => {
                                const updated = [...keyFragments];
                                updated[index] = e.target.value;
                                setKeyFragments(updated);
                              }}
                              className="w-full px-3 py-2 bg-paper border border-ink/20 focus:border-pine rounded-sm text-xs font-mono text-ink"
                            />
                          ))}
                        </div>

                        <div className="flex flex-wrap gap-3">
                          <button
                            type="button"
                            onClick={() => {
                              setShowCeremony(false);
                              setKeyFragments(['', '', '']);
                              setCeremonyError('');
                            }}
                            className="px-4 py-2 border border-ink/20 bg-stone rounded-sm text-xs font-medium text-ink"
                          >
                            Cancel
                          </button>
                          <button
                            type="button"
                            onClick={executeFinalization}
                            disabled={isDecrypting || keyFragments.some((k) => !k.trim())}
                            className="flex-1 py-2 px-4 bg-pine hover:bg-pine-hover text-on-accent rounded-sm text-xs font-medium flex items-center justify-center gap-2 disabled:opacity-50 transition-colors duration-150"
                          >
                            <LockIcon className="w-3.5 h-3.5" />
                            {isDecrypting ? 'Reconstructing & Decrypting...' : 'Combine Shards & Decrypt'}
                          </button>
                        </div>
                      </div>
                    ) : (
                      <button
                        type="button"
                        onClick={() => setShowCeremony(true)}
                        className="w-full py-3 bg-pine hover:bg-pine-hover text-on-accent rounded-sm text-xs font-medium flex items-center justify-center gap-2 transition-colors duration-150"
                      >
                        <UnlockIcon className="w-4 h-4" />
                        Initiate Threshold Decryption Ceremony
                      </button>
                    )
                  ) : (
                    <div className="p-4 bg-inset border border-ink/15 rounded-sm text-center text-xs font-mono text-ink-secondary">
                      Awaiting Administrative Threshold Decryption Ceremony
                    </div>
                  )}
                </div>
              ) : (
                <div
                  className={`border rounded-sm p-5 space-y-5 ${
                    finalStatus.includes('NULLIFIED') || finalStatus.includes('FAILED')
                      ? 'bg-crimson-soft border-crimson/35'
                      : 'bg-inset border-pine/35'
                  }`}
                >
                  <div
                    className={`text-xs font-mono font-semibold flex items-center gap-2 ${
                      finalStatus.includes('NULLIFIED') || finalStatus.includes('FAILED')
                        ? 'text-crimson-ink'
                        : 'text-pine-ink'
                    }`}
                  >
                    {finalStatus.includes('NULLIFIED') || finalStatus.includes('FAILED') ? (
                      <AlertIcon className="w-4 h-4" />
                    ) : (
                      <CheckIcon className="w-4 h-4" />
                    )}
                    FINAL STATUS: {finalStatus.replace(/_/g, ' ')}
                  </div>

                  {decryptedResults && Object.keys(decryptedResults).length > 0 ? (
                    <div className="space-y-4">
                      {/* Proportional stacked vote summary bar */}
                      {(() => {
                        const entries = Object.entries(decryptedResults);
                        const total = calculateTotal(decryptedResults);
                        return (
                          <div className="space-y-2 pb-2 border-b border-ink/10">
                            <div className="flex justify-between text-[11px] font-mono text-ink-muted">
                              <span>TOTAL VERIFIED BALLOTS</span>
                              <span className="text-ink font-semibold tabular-figures">{total}</span>
                            </div>
                            <div className="w-full h-3 bg-stone border border-ink/15 rounded-xs overflow-hidden flex">
                              {entries.map(([name, votes], i) => {
                                const pct = total > 0 ? (Number(votes) / total) * 100 : 0;
                                const isRej = name === 'NOTA' || name === 'RECALL_NO';
                                const fill = isRej ? 'bg-crimson' : i % 2 === 0 ? 'bg-pine' : 'bg-cyanledger';
                                return (
                                  <div
                                    key={name}
                                    title={`${name}: ${votes} (${pct.toFixed(1)}%)`}
                                    className={`${fill} h-full`}
                                    style={{ width: `${pct}%` }}
                                  />
                                );
                              })}
                            </div>
                          </div>
                        );
                      })()}
                      {Object.entries(decryptedResults).map(([candidateName, votes], idx) => {
                        const total = calculateTotal(decryptedResults);
                        const percentage = total > 0 ? (Number(votes) / total) * 100 : 0;
                        const isRejection = candidateName === 'NOTA' || candidateName === 'RECALL_NO';
                        return (
                          <div key={idx} className="space-y-1.5">
                            <div className="flex justify-between items-baseline text-xs">
                              <span className="font-semibold text-ink">{candidateName}</span>
                              <span className="font-mono text-ink tabular-figures">
                                {votes} ({percentage.toFixed(1)}%)
                              </span>
                            </div>
                            <div className="w-full bg-stone rounded-xs h-2.5 overflow-hidden border border-ink/10">
                              <div
                                className={`h-full ${isRejection ? 'bg-crimson' : idx % 2 === 0 ? 'bg-pine' : 'bg-cyanledger'}`}
                                style={{ width: `${percentage}%` }}
                              />
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  ) : (
                    <p className="text-xs font-mono text-ink-muted">No finalized ballots recorded.</p>
                  )}

                  <div className="pt-3 border-t border-ink/10 text-[11px] font-mono text-ink-secondary flex flex-wrap items-center justify-between gap-2">
                    <span>THRESHOLD DECRYPTION PROOF</span>
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={exportAuditJson}
                        className="px-2.5 py-1 bg-stone hover:bg-paper border border-ink/20 rounded-xs text-ink inline-flex items-center gap-1.5 transition-colors duration-150"
                      >
                        <DownloadIcon className="w-3.5 h-3.5 text-pine" />
                        Export Audit JSON
                      </button>
                      <span className="px-2 py-0.5 bg-pine-soft text-pine-ink border border-pine/25 rounded-xs">
                        VERIFIED
                      </span>
                    </div>
                  </div>
                </div>
              )}
            </div>
          ) : null}
        </div>
      </div>

      {/* Independent Ballot Inclusion Verification */}
      <div className="pt-6 border-t border-ink/10 space-y-3">
        <h3 className="text-sm font-semibold text-ink">Verify Ballot Inclusion by Nullifier Receipt</h3>
        <form onSubmit={verifyBallotReceipt} className="flex flex-col sm:flex-row gap-3">
          <input
            type="text"
            aria-label="Ballot nullifier hash"
            value={receiptHash}
            onChange={(e) => setReceiptHash(e.target.value)}
            placeholder="Paste ballot nullifier hash"
            className="flex-1 px-3 py-2 bg-paper border border-ink/20 focus:border-pine rounded-sm text-xs font-mono text-ink"
          />
          <button
            type="submit"
            disabled={isVerifyingReceipt || !receiptHash.trim()}
            className="px-4 py-2 bg-pine hover:bg-pine-hover text-on-accent rounded-sm text-xs font-medium disabled:opacity-50"
          >
            {isVerifyingReceipt ? 'Checking Ledger...' : 'Verify Inclusion'}
          </button>
        </form>

        {receiptError && (
          <div className="p-3 bg-crimson-soft border border-crimson/30 text-crimson-ink text-xs rounded-sm" role="alert">
            {receiptError}
          </div>
        )}

        {receiptResult && (
          <div className="p-4 bg-pine-soft border border-pine/30 rounded-sm text-xs font-mono text-pine-ink grid grid-cols-1 sm:grid-cols-3 gap-2">
            <div>STATUS: {receiptResult.status}</div>
            <div>BLOCK INDEX: {receiptResult.blockIndex ?? 'MEMPOOL'}</div>
            <div className="truncate">ELECTION: {receiptResult.electionId}</div>
          </div>
        )}
      </div>
    </section>
  );
}
