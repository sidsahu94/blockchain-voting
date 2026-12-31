// frontend/src/components/VoterDashboard.jsx
import { useState, useEffect } from 'react';
import api from '../api/client.js';
import { AlertIcon, CheckIcon, CloseIcon, CopyIcon, DocumentIcon, LockIcon, VoteIcon } from './Icons.jsx';
import BiometricScanner from './BiometricScanner.jsx';
import { decryptKey } from '../utils/vault.js';
import { generateZkProof, stringToSnarkField } from '../utils/zkpClient.js';
import CandidateModal from './CandidateModal.jsx';
import { SkeletonCardList, SkeletonDossierGrid } from './Skeleton.jsx';

export default function VoterDashboard() {
  const [elections, setElections] = useState([]);
  const [isLoading, setIsLoading] = useState(true);
  const [tab, setTab] = useState('ACTIVE');
  const [selectedElection, setSelectedElection] = useState(null);
  const [selectedCandidate, setSelectedCandidate] = useState(null);
  const [processingState, setProcessingState] = useState('');
  const [biometricTarget, setBiometricTarget] = useState(null);
  const [ballotReceipt, setBallotReceipt] = useState(null);
  const [receiptCopied, setReceiptCopied] = useState(false);

  const [vaultPassphrase, setVaultPassphrase] = useState('');
  const [needsPassphrase, setNeedsPassphrase] = useState(false);
  const [txStage, setTxStage] = useState('IDLE'); // IDLE | SUBMITTING | PENDING | CONFIRMED | FAILED

  useEffect(() => {
    if (!biometricTarget) return;
    const handleEsc = (e) => {
      if (e.key === 'Escape' && txStage !== 'SUBMITTING') {
        resetVoteModal();
      }
    };
    window.addEventListener('keydown', handleEsc);
    return () => window.removeEventListener('keydown', handleEsc);
  }, [biometricTarget, txStage]);

  useEffect(() => {
    let active = true;
    const fetchElections = async () => {
      try {
        setIsLoading(true);
        const res = await api.get('/elections');
        if (active) setElections(res.data);
      } catch (err) {
        console.error(err);
      } finally {
        if (active) setIsLoading(false);
      }
    };
    fetchElections();
    return () => {
      active = false;
    };
  }, []);

  const filteredElections = elections.filter((e) => {
    if (tab === 'ACTIVE') return e.status === 'ACTIVE' && e.election_type === 'STANDARD';
    if (tab === 'UPCOMING') return e.status === 'PENDING';
    if (tab === 'RECALL') return e.status === 'ACTIVE' && e.election_type === 'RECALL';
    return false;
  });

  const handleVoteIntent = (candidate) => {
    setSelectedCandidate(null);
    setBiometricTarget(candidate);
    setNeedsPassphrase(true);
  };

  const handleBiometricSuccess = async () => {
    if (!vaultPassphrase) {
      setTxStage('FAILED');
      setProcessingState('Passphrase required.');
      return;
    }

    setTxStage('SUBMITTING');
    setProcessingState('Syncing Network Merkle Ledger...');
    try {
      const merkleRes = await api.get('/system/merkle-proof');
      const { root, pathElements, pathIndices, publicKey } = merkleRes.data;

      setProcessingState('Unlocking Secure Vault...');
      await decryptKey(vaultPassphrase);

      setProcessingState('Generating ZK-SNARK Proof...');
      const zkpIdentity = await stringToSnarkField(publicKey);

      const circuitInput = {
        identitySecret: zkpIdentity,
        merkleRoot: root,
        pathElements,
        pathIndices,
        vote: biometricTarget.id === 'NOTA' || biometricTarget.id === 'RECALL_NO' ? 0 : 1,
        electionId: await stringToSnarkField(selectedElection.id)
      };

      const { proof, publicSignals } = await generateZkProof(circuitInput);

      setProcessingState('Broadcasting to PBFT Network...');
      const castRes = await api.post('/vote/cast', {
        electionId: selectedElection.id,
        candidate: biometricTarget.name,
        proof,
        publicSignals
      });

      const serverStatus = castRes.data?.status || 'PENDING';
      const nullifierHash = castRes.data?.nullifierHash || publicSignals?.[0] || '';
      setBallotReceipt({
        nullifierHash,
        electionTitle: selectedElection.title,
        electionId: selectedElection.id,
        status: serverStatus,
        timestamp: new Date().toISOString()
      });
      setTxStage(serverStatus === 'MINED' ? 'CONFIRMED' : 'PENDING');
      setProcessingState('Success');
    } catch (err) {
      console.error(err);
      setTxStage('FAILED');
      setProcessingState(err.response?.data?.error || err.message || 'Cryptographic Failure');
    }
  };

  const resetVoteModal = () => {
    setBiometricTarget(null);
    setProcessingState('');
    setVaultPassphrase('');
    setNeedsPassphrase(false);
    setBallotReceipt(null);
    setReceiptCopied(false);
    setTxStage('IDLE');
  };

  const copyReceiptHash = () => {
    if (!ballotReceipt?.nullifierHash) return;
    navigator.clipboard.writeText(ballotReceipt.nullifierHash);
    setReceiptCopied(true);
    setTimeout(() => setReceiptCopied(false), 2000);
  };

  let parsedCandidates = [];
  if (selectedElection?.candidates) {
    try {
      parsedCandidates =
        typeof selectedElection.candidates === 'string'
          ? JSON.parse(selectedElection.candidates)
          : selectedElection.candidates;
      if (!Array.isArray(parsedCandidates)) parsedCandidates = [];
    } catch {
      parsedCandidates = [];
    }
  }

  return (
    <div className="space-y-6">
      <section className="ledger-panel p-6 md:p-8 space-y-6">
        <div className="border-b border-ink/10 pb-5">
          <div className="flex items-center gap-2.5">
            <VoteIcon className="w-5 h-5 text-pine" />
            <h2 className="font-serif text-2xl font-semibold text-ink">Network Directives</h2>
          </div>
          <p className="text-sm text-ink-secondary mt-1.5 max-w-2xl">
            Select an active directive to review verified candidate dossiers and authorize a zero-knowledge ballot.
          </p>
        </div>

        <div className="flex flex-wrap gap-2 border-b border-ink/10 pb-4" role="tablist" aria-label="Directive categories">
          {['ACTIVE', 'UPCOMING', 'RECALL'].map((t) => (
            <button
              key={t}
              type="button"
              role="tab"
              aria-selected={tab === t}
              onClick={() => {
                setTab(t);
                setSelectedElection(null);
              }}
              className={`px-4 py-2 text-xs font-medium rounded-sm border transition-colors duration-150 ${
                tab === t
                  ? 'bg-pine text-on-accent border-pine'
                  : 'bg-stone text-ink-secondary border-ink/15 hover:text-ink'
              }`}
            >
              {t === 'RECALL' ? 'Right to Recall' : `${t.charAt(0) + t.slice(1).toLowerCase()} Directives`}
            </button>
          ))}
        </div>

        {isLoading ? (
          <div className="space-y-6">
            <SkeletonCardList count={2} />
            <SkeletonDossierGrid count={2} />
          </div>
        ) : (
          <div className="space-y-6">
            <div className="flex flex-wrap gap-3">
              {filteredElections.map((e) => (
                <button
                  key={e.id}
                  type="button"
                  onClick={() => setSelectedElection(e)}
                  className={`px-4 py-2.5 rounded-sm border text-sm font-medium transition-colors duration-150 ${
                    selectedElection?.id === e.id
                      ? 'bg-pine-soft border-pine text-pine-ink'
                      : 'bg-inset border-ink/20 text-ink hover:bg-stone'
                  }`}
                >
                  {e.title}
                </button>
              ))}
              {filteredElections.length === 0 && (
                <p className="text-sm text-ink-muted font-mono">
                  No directives published for this category.
                </p>
              )}
            </div>

            {selectedElection && (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-2">
                {parsedCandidates.map((candidate, idx) => (
                  <article
                    key={idx}
                    className="ledger-subpanel p-5 flex flex-col justify-between gap-4 border border-ink/15"
                  >
                    <div className="space-y-3">
                      <div className="flex items-center gap-4">
                        {candidate.photo ? (
                          <img
                            src={candidate.photo}
                            alt={candidate.name}
                            className="w-16 h-16 rounded-sm object-cover border border-ink/20 bg-inset shrink-0"
                          />
                        ) : (
                          <div className="w-16 h-16 rounded-sm bg-inset border border-ink/20 flex items-center justify-center shrink-0">
                            <span className="text-lg font-mono font-semibold text-pine-ink">
                              {candidate.name?.charAt(0) || 'C'}
                            </span>
                          </div>
                        )}
                        <div>
                          <h3 className="text-base font-semibold text-ink">{candidate.name}</h3>
                          <p className="text-xs font-mono text-pine-ink mt-0.5">
                            {candidate.role || candidate.position || 'CANDIDATE'}
                          </p>
                        </div>
                      </div>
                      <p className="text-xs text-ink-secondary line-clamp-3 leading-relaxed">
                        {candidate.desc || candidate.work_done || 'Dossier submitted for civic review.'}
                      </p>
                    </div>

                    <button
                      type="button"
                      onClick={() => setSelectedCandidate(candidate)}
                      className="w-full py-2 px-3 bg-inset hover:bg-pine hover:text-on-accent border border-ink/20 rounded-sm text-xs font-medium text-ink transition-colors duration-150"
                    >
                      Inspect Candidate Dossier
                    </button>
                  </article>
                ))}
              </div>
            )}

            {selectedElection && tab === 'ACTIVE' && (
              <div className="pt-6 border-t border-ink/10">
                <div className="p-5 bg-crimson-soft border border-crimson/30 rounded-sm flex flex-col md:flex-row items-start md:items-center justify-between gap-4">
                  <div className="space-y-1">
                    <h3 className="text-sm font-semibold text-crimson-ink flex items-center gap-2">
                      <AlertIcon className="w-4 h-4" />
                      N.O.T.A Directive (80% Nullification Threshold)
                    </h3>
                    <p className="text-xs text-ink-secondary max-w-xl leading-relaxed">
                      None of the Above. If NOTA reaches or exceeds 80% upon threshold decryption, all active candidates
                      are disqualified and a re-election protocol triggers automatically.
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => handleVoteIntent({ name: 'NOTA', id: 'NOTA' })}
                    className="px-5 py-2.5 bg-crimson hover:bg-crimson-ink text-on-accent rounded-sm text-xs font-medium whitespace-nowrap transition-colors duration-150"
                  >
                    Cast NOTA Ballot
                  </button>
                </div>
              </div>
            )}

            {selectedElection && tab === 'RECALL' && (
              <div className="pt-6 border-t border-ink/10">
                <div className="p-5 bg-ochre-soft border border-ochre/30 rounded-sm flex flex-col md:flex-row items-start md:items-center justify-between gap-4">
                  <div className="space-y-1">
                    <h3 className="text-sm font-semibold text-ochre-ink flex items-center gap-2">
                      <AlertIcon className="w-4 h-4" />
                      Right to Recall Vote (70% Removal Threshold)
                    </h3>
                    <p className="text-xs text-ink-secondary max-w-xl leading-relaxed">
                      Cast a binary recall vote. If at least 70% of finalized ballots authorize recall, the directive passes threshold enforcement.
                    </p>
                  </div>
                  <div className="flex flex-wrap items-center gap-2.5 shrink-0">
                    <button
                      type="button"
                      onClick={() => handleVoteIntent({ name: 'RECALL_YES', id: 'RECALL_YES' })}
                      className="px-4 py-2.5 bg-crimson hover:bg-crimson-ink text-on-accent rounded-sm text-xs font-medium whitespace-nowrap transition-colors duration-150"
                    >
                      Vote Recall YES
                    </button>
                    <button
                      type="button"
                      onClick={() => handleVoteIntent({ name: 'RECALL_NO', id: 'RECALL_NO' })}
                      className="px-4 py-2.5 bg-pine hover:bg-pine-hover text-on-accent rounded-sm text-xs font-medium whitespace-nowrap transition-colors duration-150"
                    >
                      Vote Recall NO
                    </button>
                  </div>
                </div>
              </div>
            )}
          </div>
        )}
      </section>

      {selectedCandidate && (
        <CandidateModal
          candidate={selectedCandidate}
          onClose={() => setSelectedCandidate(null)}
          onVote={handleVoteIntent}
        />
      )}

      {biometricTarget && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-ink/50"
          role="dialog"
          aria-modal="true"
          aria-labelledby="confirm-ballot-title"
        >
          <div className="ledger-panel max-w-md w-full max-h-[90dvh] overflow-y-auto p-6 space-y-5 relative sc-enter">
            <button
              type="button"
              aria-label="Cancel ballot submission"
              onClick={resetVoteModal}
              className="absolute top-4 right-4 p-1.5 bg-stone hover:bg-ink/10 border border-ink/15 rounded-sm text-ink transition-colors duration-150"
            >
              <CloseIcon className="w-4 h-4" />
            </button>

            <div className="text-center space-y-2 pt-2">
              {biometricTarget.id === 'NOTA' || biometricTarget.id === 'RECALL_YES' ? (
                <div className="w-14 h-14 mx-auto bg-crimson-soft border border-crimson/30 rounded-sm flex items-center justify-center text-crimson">
                  <AlertIcon className="w-6 h-6" />
                </div>
              ) : biometricTarget.id === 'RECALL_NO' ? (
                <div className="w-14 h-14 mx-auto bg-pine-soft border border-pine/30 rounded-sm flex items-center justify-center text-pine">
                  <CheckIcon className="w-6 h-6" />
                </div>
              ) : biometricTarget.photo ? (
                <img
                  src={biometricTarget.photo}
                  alt={biometricTarget.name}
                  className="w-16 h-16 rounded-sm mx-auto border border-ink/20 object-cover"
                />
              ) : (
                <div className="w-16 h-16 rounded-sm bg-stone mx-auto border border-ink/20 flex items-center justify-center">
                  <span className="text-lg font-mono font-semibold text-pine-ink">
                    {biometricTarget.name?.charAt(0)}
                  </span>
                </div>
              )}
              <h3 id="confirm-ballot-title" className="text-lg font-semibold text-ink">
                Confirm Ballot: {biometricTarget.name}
              </h3>
              <p className="text-xs font-mono text-ink-muted">
                ACTION IS CRYPTOGRAPHICALLY IRREVERSIBLE
              </p>
            </div>

            {/* Explicit transaction lifecycle indicator (never claims confirmed before server/block finality) */}
            <ol
              className="grid grid-cols-3 divide-x divide-ink/10 border-y border-ink/10 py-2 text-[11px] font-mono text-center"
              aria-label="Ballot transaction status"
            >
              <li
                className={
                  txStage === 'SUBMITTING' || txStage === 'PENDING' || txStage === 'CONFIRMED'
                    ? 'text-cyanledger-ink font-semibold'
                    : txStage === 'FAILED'
                    ? 'text-crimson-ink font-semibold'
                    : 'text-ink-muted'
                }
              >
                {txStage === 'FAILED' ? 'FAILED' : 'SUBMITTED'}
              </li>
              <li
                className={
                  txStage === 'PENDING' || txStage === 'CONFIRMED'
                    ? 'text-ochre-ink font-semibold'
                    : 'text-ink-muted'
                }
              >
                PENDING
              </li>
              <li className={txStage === 'CONFIRMED' ? 'text-pine-ink font-semibold' : 'text-ink-muted'}>
                CONFIRMED
              </li>
            </ol>

            {!processingState ? (
              <div className="space-y-4">
                {needsPassphrase ? (
                  <div className="ledger-subpanel p-4 space-y-3">
                    <label htmlFor="vault-unlock-passphrase" className="text-xs font-semibold text-ink flex items-center gap-2">
                      <LockIcon className="w-4 h-4 text-pine" />
                      Local Vault Passphrase
                    </label>
                    <input
                      id="vault-unlock-passphrase"
                      type="password"
                      value={vaultPassphrase}
                      onChange={(e) => setVaultPassphrase(e.target.value)}
                      placeholder="Enter 12+ character passphrase"
                      className="w-full px-3 py-2.5 bg-inset border border-ink/20 focus:border-pine rounded-sm text-sm font-mono text-ink"
                    />
                    <button
                      type="button"
                      onClick={() => setNeedsPassphrase(false)}
                      disabled={!vaultPassphrase}
                      className="w-full py-2.5 bg-pine hover:bg-pine-hover text-on-accent rounded-sm text-xs font-medium disabled:opacity-50 transition-colors duration-150"
                    >
                      Proceed to Hardware Challenge
                    </button>
                  </div>
                ) : (
                  <BiometricScanner onVerify={handleBiometricSuccess} />
                )}
              </div>
            ) : (
              <div className="p-5 ledger-subpanel text-center space-y-4">
                {processingState === 'Success' ? (
                  <div className="w-12 h-12 mx-auto bg-pine-soft border border-pine/30 rounded-sm flex items-center justify-center text-pine">
                    <DocumentIcon className="w-6 h-6" />
                  </div>
                ) : processingState.includes('Failure') ||
                  processingState.includes('Required') ||
                  processingState.includes('Invalid') ||
                  processingState.includes('Double') ||
                  processingState.includes('failed') ? (
                  <div className="w-12 h-12 mx-auto bg-crimson-soft border border-crimson/30 rounded-sm flex items-center justify-center text-crimson">
                    <AlertIcon className="w-6 h-6" />
                  </div>
                ) : (
                  <div className="w-8 h-8 mx-auto border-2 border-ink/20 border-t-pine rounded-sm animate-spin" />
                )}
                <p
                  className={`font-mono text-xs font-medium ${
                    processingState === 'Success'
                      ? 'text-pine-ink'
                      : processingState.includes('Failure') ||
                        processingState.includes('Invalid') ||
                        processingState.includes('Double') ||
                        processingState.includes('failed')
                      ? 'text-crimson-ink'
                      : 'text-ink'
                  }`}
                >
                  {processingState === 'Success' ? 'Ballot Anchored in PBFT Mempool' : processingState}
                </p>

                {ballotReceipt && (
                  <div className="text-left space-y-3 pt-2 border-t border-ink/10 sc-receipt-settle">
                    <div className="text-[11px] font-mono text-ink-muted">
                      BALLOT NULLIFIER RECEIPT ({ballotReceipt.status})
                    </div>
                    <div className="flex items-center gap-2">
                      <input
                        type="text"
                        readOnly
                        aria-label="Ballot nullifier receipt"
                        value={ballotReceipt.nullifierHash}
                        className="flex-1 px-2.5 py-2 bg-inset border border-ink/20 rounded-sm text-xs font-mono text-ink"
                      />
                      <button
                        type="button"
                        aria-label="Copy nullifier receipt"
                        onClick={copyReceiptHash}
                        className="p-2 bg-inset hover:bg-paper border border-ink/20 rounded-sm text-ink"
                      >
                        {receiptCopied ? <CheckIcon className="w-4 h-4 text-pine" /> : <CopyIcon className="w-4 h-4" />}
                      </button>
                    </div>
                    <p className="text-[11px] text-ink-secondary leading-relaxed">
                      Save this nullifier hash to audit inclusion in the Tally Explorer without revealing your choice.
                    </p>
                    <button
                      type="button"
                      onClick={resetVoteModal}
                      className="w-full py-2 bg-pine hover:bg-pine-hover text-on-accent rounded-sm text-xs font-medium"
                    >
                      Done
                    </button>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
