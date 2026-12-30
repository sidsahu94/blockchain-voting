// frontend/src/components/Profile.jsx
import { useContext } from 'react';
import { AuthContext } from '../context/AuthContext.jsx';
import { ClockIcon, FingerprintIcon, KeyIcon, ShieldIcon } from './Icons.jsx';

export default function Profile() {
  const { user } = useContext(AuthContext);

  if (!user) return null;

  return (
    <section className="ledger-panel p-6 md:p-8 space-y-6">
      <div className="flex flex-col sm:flex-row items-center sm:items-start gap-6 border-b border-ink/10 pb-6">
        <div className="w-28 h-28 rounded-sm border border-ink/25 bg-stone overflow-hidden shrink-0 flex items-center justify-center">
          {user.photo ? (
            <img src={user.photo} alt={user.name} className="w-full h-full object-cover" />
          ) : (
            <span className="text-3xl font-mono font-semibold text-pine-ink">
              {user.name.charAt(0)}
            </span>
          )}
        </div>

        <div className="flex-1 text-center sm:text-left space-y-3">
          <div>
            <h2 className="text-2xl font-semibold text-ink">{user.name}</h2>
            <div className="flex flex-wrap items-center justify-center sm:justify-start gap-2 mt-2">
              <span className="px-2.5 py-0.5 rounded-xs text-xs font-mono bg-pine-soft text-pine-ink border border-pine/25 uppercase">
                {user.role} CLEARANCE
              </span>
              <span className="px-2.5 py-0.5 rounded-xs text-xs font-mono bg-stone text-ink-secondary border border-ink/15 flex items-center gap-1.5">
                <FingerprintIcon className="w-3.5 h-3.5 text-pine" />
                DEVICE VAULT BOUND
              </span>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
            <div className="ledger-subpanel p-3.5 text-left">
              <div className="text-[11px] font-mono text-ink-muted flex items-center gap-1.5 mb-1">
                <KeyIcon className="w-3.5 h-3.5 text-pine" />
                SECURITY STAMP
              </div>
              <div className="text-xs font-mono text-ink truncate">
                {user.stamp || 'Pending key generation'}
              </div>
            </div>

            <div className="ledger-subpanel p-3.5 text-left">
              <div className="text-[11px] font-mono text-ink-muted flex items-center gap-1.5 mb-1">
                <ClockIcon className="w-3.5 h-3.5 text-pine" />
                SESSION STATE
              </div>
              <div className="text-xs font-mono text-pine-ink font-medium">
                Active Authenticated Node
              </div>
            </div>
          </div>
        </div>
      </div>

      <div className="space-y-3">
        <h3 className="text-xs font-mono font-semibold text-ink-muted uppercase">
          Zero-Knowledge Credential Storage
        </h3>
        <div className="ledger-subpanel p-5 space-y-3">
          <div className="flex items-center justify-between p-3 bg-pine-soft border border-pine/30 rounded-sm">
            <span className="text-xs font-medium text-pine-ink flex items-center gap-2">
              <ShieldIcon className="w-4 h-4" />
              AES-256-GCM Local Vault Encryption Active
            </span>
            <span className="text-[11px] font-mono text-pine-ink">CLIENT ONLY</span>
          </div>
          <p className="text-xs text-ink-secondary leading-relaxed">
            Your private signing key is encrypted exclusively on this device via AES-256-GCM. The SecureChain
            backend retains only your public key commitment for 20-level Poseidon Merkle inclusion verification.
          </p>
        </div>
      </div>
    </section>
  );
}
