// frontend/src/components/LegalDocs.jsx
import { useEffect } from 'react';
import { CloseIcon, DocumentIcon, ShieldIcon } from './Icons.jsx';

export default function LegalDocs({ docType, onClose, onSwitchDoc }) {
  useEffect(() => {
    const handleKey = (e) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', handleKey);
    return () => window.removeEventListener('keydown', handleKey);
  }, [onClose]);

  if (!docType) return null;

  const isTos = docType === 'tos';

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-ink/50"
      role="dialog"
      aria-modal="true"
      aria-labelledby="legal-doc-title"
    >
      <div className="ledger-panel w-full max-w-3xl max-h-[88vh] flex flex-col">
        <div className="flex items-center justify-between px-6 py-4 border-b border-ink/15 bg-stone">
          <div className="flex items-center gap-3">
            {isTos ? (
              <DocumentIcon className="w-5 h-5 text-pine" />
            ) : (
              <ShieldIcon className="w-5 h-5 text-pine" />
            )}
            <h2 id="legal-doc-title" className="font-serif text-lg font-semibold text-ink">
              {isTos ? 'Terms of Service' : 'Privacy Policy'}
            </h2>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => onSwitchDoc(isTos ? 'privacy' : 'tos')}
              className="px-3 py-1.5 text-xs font-medium text-ink-secondary border border-ink/20 bg-inset rounded-sm hover:bg-stone transition-colors duration-150"
            >
              {isTos ? 'View Privacy Policy' : 'View Terms of Service'}
            </button>
            <button
              type="button"
              onClick={onClose}
              aria-label="Close legal document"
              className="p-1.5 text-ink-secondary hover:text-ink border border-ink/15 bg-inset rounded-sm transition-colors duration-150"
            >
              <CloseIcon className="w-4 h-4" />
            </button>
          </div>
        </div>

        <div className="p-6 md:p-8 overflow-y-auto space-y-6 text-sm text-ink-secondary leading-relaxed">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-4 border-b border-ink/10 text-xs font-mono text-ink-muted">
            <span>DOCUMENT: {isTos ? 'SC-LEGAL-TOS-2026' : 'SC-LEGAL-PRIV-2026'}</span>
            <span>EFFECTIVE: DECEMBER 2026</span>
          </div>

          {isTos ? (
            <>
              <section className="space-y-2">
                <h3 className="text-sm font-semibold text-ink">1. Scope of Service</h3>
                <p>
                  SecureChain provides cryptographic ballot submission, zero-knowledge eligibility verification,
                  Paillier threshold homomorphic vote aggregation, and Practical Byzantine Fault Tolerance (PBFT)
                  ledger finality for authorized governance directives.
                </p>
              </section>

              <section className="space-y-2">
                <h3 className="text-sm font-semibold text-ink">2. Non-Custodial Key Responsibility</h3>
                <p>
                  Your ballot signing secret and encrypted vault file are stored locally on your device using
                  AES-256-GCM encryption. SecureChain operators never hold your plaintext private key or recovery
                  passphrase. Loss of your local passphrase without distributed guardian recovery shards prevents
                  signing future ballots.
                </p>
              </section>

              <section className="space-y-2">
                <h3 className="text-sm font-semibold text-ink">3. Ballot Finality and Single-Vote Enforcement</h3>
                <p>
                  Each directive issues a deterministic nullifier derived from your identity commitment and the
                  directive identifier. Once a Groth16 Zero-Knowledge Proof is verified and committed to the PBFT
                  ledger, the ballot is immutable and cannot be altered, retracted, or recast.
                </p>
              </section>

              <section className="space-y-2">
                <h3 className="text-sm font-semibold text-ink">4. Governance Nullification Rules</h3>
                <p>
                  Standard directives enforce an 80% NOTA (None of the Above) nullification rule upon threshold
                  decryption. Recall directives enforce a 70% threshold. Multi-party decryption requires a minimum
                  quorum of 3 of 5 trustee Shamir shards.
                </p>
              </section>

              <section className="space-y-2">
                <h3 className="text-sm font-semibold text-ink">5. Acceptable Conduct</h3>
                <p>
                  Automated request flooding, replay attacks against spent nullifiers, or submission of falsified
                  household sponsorship documents will result in cryptographic rejection and revocation of
                  node session privileges.
                </p>
              </section>
            </>
          ) : (
            <>
              <section className="space-y-2">
                <h3 className="text-sm font-semibold text-ink">1. Zero-Knowledge Ballot Anonymity</h3>
                <p>
                  Votes cast through SecureChain are accompanied by a Groth16 Zero-Knowledge Proof over a 20-level
                  Poseidon Merkle tree. Validators verify membership and uniqueness via the public nullifier hash
                  without learning which registered voter submitted which candidate selection.
                </p>
              </section>

              <section className="space-y-2">
                <h3 className="text-sm font-semibold text-ink">2. Client-Side Biometrics and WebAuthn</h3>
                <p>
                  Hardware authentication challenges (WebAuthn, FaceID, TouchID, or Windows Hello) execute entirely
                  inside your device secure enclave. Biometric templates never leave your hardware and are never
                  transmitted to or stored on SecureChain servers.
                </p>
              </section>

              <section className="space-y-2">
                <h3 className="text-sm font-semibold text-ink">3. Identity and Sponsorship Records</h3>
                <p>
                  Account registration stores your full name, email address, public identity key, optional profile
                  image, and optional household sponsor linkage solely to maintain the Merkle eligibility registry
                  and authenticate sessions via HttpOnly cookies.
                </p>
              </section>

              <section className="space-y-2">
                <h3 className="text-sm font-semibold text-ink">4. Household Document OCR</h3>
                <p>
                  Household sponsorship verification runs local Tesseract optical character recognition in your
                  browser first. When fallback server processing is invoked, image buffers are processed strictly in
                  transient memory to confirm matching names and are discarded immediately after verification.
                </p>
              </section>

              <section className="space-y-2">
                <h3 className="text-sm font-semibold text-ink">5. Local Vault Revocation</h3>
                <p>
                  You may export your encrypted passport backup or permanently erase your local device vault at any
                  time from the System Settings panel. Historical zero-knowledge ledger commitments remain anchored
                  to preserve election auditability without revealing voter identity.
                </p>
              </section>
            </>
          )}
        </div>

        <div className="px-6 py-4 border-t border-ink/15 bg-stone flex justify-end">
          <button
            type="button"
            onClick={onClose}
            className="px-5 py-2 bg-pine hover:bg-pine-hover text-on-accent text-xs font-semibold rounded-sm transition-colors duration-150"
          >
            Acknowledge & Close
          </button>
        </div>
      </div>
    </div>
  );
}
