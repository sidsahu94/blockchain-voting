// frontend/src/components/FamilyVault.jsx
import { useState, useEffect } from 'react';
import api from '../api/client.js';
import { CheckIcon, CopyIcon, KeyIcon, LinkIcon, ShieldIcon, UsersIcon } from './Icons.jsx';
import { SkeletonCardList } from './Skeleton.jsx';

export default function FamilyVault() {
  const [familyMembers, setFamilyMembers] = useState([]);
  const [isLoading, setIsLoading] = useState(true);
  const [inviteLink, setInviteLink] = useState('');
  const [isGenerating, setIsGenerating] = useState(false);
  const [copied, setCopied] = useState(false);

  // Social Key Recovery State
  const [guardianId, setGuardianId] = useState('');
  const [encryptedFragment, setEncryptedFragment] = useState('');
  const [storedFragments, setStoredFragments] = useState([]);
  const [assignedFragments, setAssignedFragments] = useState([]);
  const [recoveryNotice, setRecoveryNotice] = useState('');
  const [isStoringFragment, setIsStoringFragment] = useState(false);

  const loadVaultData = async () => {
    try {
      setIsLoading(true);
      const [membersRes, fragmentsRes, assignedRes] = await Promise.allSettled([
        api.get('/family/members'),
        api.get('/recovery/fragments'),
        api.get('/recovery/assigned-fragments')
      ]);

      if (membersRes.status === 'fulfilled') setFamilyMembers(membersRes.value.data || []);
      if (fragmentsRes.status === 'fulfilled') setStoredFragments(fragmentsRes.value.data?.fragments || []);
      if (assignedRes.status === 'fulfilled') setAssignedFragments(assignedRes.value.data?.assignedFragments || []);
    } catch (err) {
      console.error('Failed to load family & recovery vault', err);
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    loadVaultData();
  }, []);

  const handleGenerateInvite = async () => {
    setIsGenerating(true);
    try {
      const res = await api.post('/family/invite');
      setInviteLink(res.data.inviteLink);
    } catch (err) {
      console.error(err);
    } finally {
      setIsGenerating(false);
    }
  };

  const copyToClipboard = () => {
    navigator.clipboard.writeText(inviteLink);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const handleStoreFragment = async (e) => {
    e.preventDefault();
    setRecoveryNotice('');
    setIsStoringFragment(true);
    try {
      await api.post('/recovery/store-fragment', {
        guardianId: guardianId.trim(),
        encryptedFragment: encryptedFragment.trim()
      });
      setGuardianId('');
      setEncryptedFragment('');
      setRecoveryNotice('Recovery fragment anchored with guardian.');
      await loadVaultData();
    } catch (err) {
      setRecoveryNotice(err.response?.data?.error || 'Failed to store recovery fragment.');
    } finally {
      setIsStoringFragment(false);
    }
  };

  return (
    <div className="space-y-6">
      <section className="ledger-panel p-6 md:p-8 space-y-6">
        <div className="flex items-center gap-3 border-b border-ink/10 pb-5">
          <div className="p-2.5 bg-pine-soft border border-pine/25 rounded-sm text-pine">
            <UsersIcon className="w-5 h-5" />
          </div>
          <div>
            <h2 className="text-xl font-semibold text-ink">Household Web of Trust</h2>
            <p className="text-xs font-mono text-ink-muted">CRYPTOGRAPHIC FAMILY SPONSORSHIP</p>
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 items-start">
          <div className="ledger-subpanel p-5 space-y-4">
            <h3 className="text-sm font-semibold text-ink flex items-center gap-2">
              <LinkIcon className="w-4 h-4 text-pine" />
              Sponsor a Household Member
            </h3>
            <p className="text-xs text-ink-secondary leading-relaxed">
              Issue a 24-hour signed sponsorship link. The applicant must present a shared household record verified
              through local optical character recognition during onboarding.
            </p>

            {!inviteLink ? (
              <button
                type="button"
                onClick={handleGenerateInvite}
                disabled={isGenerating}
                className="w-full py-2.5 px-4 bg-pine hover:bg-pine-hover text-on-accent rounded-sm text-xs font-medium flex items-center justify-center gap-2 disabled:opacity-50 transition-colors duration-150"
              >
                <LinkIcon className="w-4 h-4" />
                <span>{isGenerating ? 'Signing Token...' : 'Generate Signed Invite Link'}</span>
              </button>
            ) : (
              <div className="bg-inset border border-pine/30 p-3.5 rounded-sm space-y-2">
                <div className="text-[11px] font-mono text-pine-ink font-semibold">
                  INVITE TOKEN ACTIVE (24H EXPIRY)
                </div>
                <div className="flex items-center gap-2">
                  <input
                    type="text"
                    aria-label="Signed family invite link"
                    value={inviteLink}
                    readOnly
                    className="flex-1 bg-paper border border-ink/20 rounded-sm px-2.5 py-2 text-xs font-mono text-ink"
                  />
                  <button
                    type="button"
                    aria-label="Copy invite link"
                    onClick={copyToClipboard}
                    className="p-2 bg-stone hover:bg-ink/10 border border-ink/20 rounded-sm text-ink transition-colors duration-150"
                  >
                    {copied ? <CheckIcon className="w-4 h-4 text-pine" /> : <CopyIcon className="w-4 h-4" />}
                  </button>
                </div>
              </div>
            )}
          </div>

          <div className="space-y-3">
            <h3 className="text-sm font-semibold text-ink flex items-center gap-2">
              <ShieldIcon className="w-4 h-4 text-pine" />
              Verified Household Nodes
            </h3>

            {isLoading ? (
              <SkeletonCardList count={2} />
            ) : familyMembers.length === 0 ? (
              <div className="ledger-subpanel p-6 text-center">
                <p className="text-xs text-ink-muted font-mono">
                  No household members sponsored by this passport yet.
                </p>
              </div>
            ) : (
              <div className="space-y-2.5 max-h-[280px] overflow-y-auto">
                {familyMembers.map((member, idx) => (
                  <div
                    key={idx}
                    className="flex items-center justify-between p-3.5 bg-inset rounded-sm border border-ink/15"
                  >
                    <div className="flex items-center gap-3">
                      {member.profile_picture ? (
                        <img
                          src={member.profile_picture}
                          alt={member.full_name}
                          className="w-10 h-10 rounded-sm object-cover border border-ink/20"
                        />
                      ) : (
                        <div className="w-10 h-10 rounded-sm bg-stone border border-ink/20 flex items-center justify-center">
                          <span className="text-xs font-mono font-semibold text-pine-ink">
                            {member.full_name.charAt(0)}
                          </span>
                        </div>
                      )}
                      <div>
                        <div className="font-semibold text-ink text-sm">{member.full_name}</div>
                        <div className="text-[11px] font-mono text-pine-ink flex items-center gap-1">
                          <CheckIcon className="w-3 h-3" />
                          OCR VERIFIED
                        </div>
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </section>

      {/* Social Key Recovery Vault */}
      <section className="ledger-panel p-6 md:p-8 space-y-5">
        <div className="flex items-center gap-2.5 border-b border-ink/10 pb-4">
          <KeyIcon className="w-5 h-5 text-pine" />
          <div>
            <h2 className="text-lg font-semibold text-ink">Guardian Social Recovery Vault</h2>
            <p className="text-xs text-ink-secondary">
              Store client-encrypted recovery fragments (Hex or Base64) for trusted household guardians.
            </p>
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 items-start">
          <form onSubmit={handleStoreFragment} className="ledger-subpanel p-5 space-y-3.5">
            <h3 className="text-sm font-semibold text-ink">Anchor Encrypted Recovery Shard</h3>
            <div>
              <label htmlFor="guardian-id-input" className="block text-xs font-medium text-ink-secondary mb-1">
                Guardian Email or Node ID
              </label>
              <input
                id="guardian-id-input"
                type="text"
                required
                value={guardianId}
                onChange={(e) => setGuardianId(e.target.value)}
                placeholder="guardian@institution.org"
                className="w-full px-3 py-2 bg-inset border border-ink/20 focus:border-pine rounded-sm text-xs font-mono text-ink"
              />
            </div>

            <div>
              <label htmlFor="fragment-data-input" className="block text-xs font-medium text-ink-secondary mb-1">
                Encrypted Shard Payload (Hex / Base64, max 2KB)
              </label>
              <textarea
                id="fragment-data-input"
                required
                rows="2"
                value={encryptedFragment}
                onChange={(e) => setEncryptedFragment(e.target.value)}
                placeholder="Paste pre-encrypted Shamir shard"
                className="w-full px-3 py-2 bg-inset border border-ink/20 focus:border-pine rounded-sm text-xs font-mono text-ink resize-none"
              />
            </div>

            {recoveryNotice && (
              <p className="text-xs font-mono text-pine-ink" role="status">
                {recoveryNotice}
              </p>
            )}

            <button
              type="submit"
              disabled={isStoringFragment || !guardianId.trim() || !encryptedFragment.trim()}
              className="w-full py-2.5 px-4 bg-pine hover:bg-pine-hover text-on-accent rounded-sm text-xs font-medium disabled:opacity-50"
            >
              {isStoringFragment ? 'Anchoring Shard...' : 'Store Recovery Fragment'}
            </button>
          </form>

          <div className="space-y-4">
            <div className="space-y-2">
              <h3 className="text-xs font-mono font-semibold text-ink-muted uppercase">
                Your Anchored Fragments ({storedFragments.length})
              </h3>
              {storedFragments.length === 0 ? (
                <p className="text-xs font-mono text-ink-muted ledger-subpanel p-4">
                  No recovery shards anchored yet.
                </p>
              ) : (
                <div className="space-y-2 max-h-36 overflow-y-auto">
                  {storedFragments.map((frag) => (
                    <div key={frag.id} className="p-3 bg-inset border border-ink/15 rounded-sm text-xs font-mono flex justify-between gap-2">
                      <span className="text-ink truncate">Guardian: {frag.guardian_id}</span>
                      <span className="text-ink-muted shrink-0">{frag.fragment_data.slice(0, 12)}...</span>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="space-y-2">
              <h3 className="text-xs font-mono font-semibold text-ink-muted uppercase">
                Assigned to You as Guardian ({assignedFragments.length})
              </h3>
              {assignedFragments.length === 0 ? (
                <p className="text-xs font-mono text-ink-muted ledger-subpanel p-4">
                  No household members have assigned recovery shards to you.
                </p>
              ) : (
                <div className="space-y-2 max-h-36 overflow-y-auto">
                  {assignedFragments.map((frag) => (
                    <div key={frag.id} className="p-3 bg-inset border border-ink/15 rounded-sm text-xs font-mono space-y-1">
                      <div className="text-ink font-semibold">{frag.voter_name} ({frag.voter_email})</div>
                      <div className="text-ink-secondary truncate">{frag.fragment_data}</div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      </section>
    </div>
  );
}
