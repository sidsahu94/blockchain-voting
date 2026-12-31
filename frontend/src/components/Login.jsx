// frontend/src/components/Login.jsx
import { useState, useContext } from 'react';
import { AuthContext } from '../context/AuthContext.jsx';
import { AlertIcon, LockIcon, MailIcon, SandboxIcon, ShieldIcon } from './Icons.jsx';
import ProtocolDemo from './ProtocolDemo.jsx';

const JOURNEY_STEPS = [
  { num: '01', label: 'Discover' },
  { num: '02', label: 'Verify' },
  { num: '03', label: 'Review' },
  { num: '04', label: 'Select' },
  { num: '05', label: 'Confirm' },
  { num: '06', label: 'Submit' },
  { num: '07', label: 'Finalize' },
  { num: '08', label: 'Receipt' }
];

export default function Login({ onOpenLegal, theme, onToggleTheme }) {
  const { login, setShowRegister } = useContext(AuthContext);
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [isProcessing, setIsProcessing] = useState(false);
  const [showSandbox, setShowSandbox] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setIsProcessing(true);
    try {
      await login(email, password);
    } catch (err) {
      setError(err.response?.data?.error || 'Authentication sequence failed.');
      setIsProcessing(false);
    }
  };

  return (
    <div className="min-h-screen bg-paper text-ink flex flex-col justify-between px-4 py-6 md:px-8 md:py-8">
      <header className="max-w-6xl w-full mx-auto flex flex-wrap items-center justify-between gap-4 border-b border-ink/12 pb-5">
        <div className="flex items-center gap-3">
          <div className="w-9 h-9 bg-pine border border-cyanledger/35 text-on-accent rounded-sm flex items-center justify-center">
            <ShieldIcon className="w-5 h-5" />
          </div>
          <div>
            <span className="text-base font-semibold tracking-tight text-ink block leading-none">
              SecureChain Ledger
            </span>
            <span className="text-xs font-mono text-cyanledger-ink">
              Verifiable Governance Infrastructure
            </span>
          </div>
        </div>

        <nav className="flex flex-wrap items-center gap-2.5" aria-label="Primary actions">
          {onToggleTheme && (
            <button
              type="button"
              onClick={onToggleTheme}
              aria-label={theme === 'light' ? 'Navy Dark theme' : 'Civic Paper theme'}
              className="px-3 py-2 text-xs font-mono border border-ink/18 bg-inset hover:bg-stone text-ink-secondary hover:text-ink rounded-sm transition-colors duration-150"
            >
              {theme === 'light' ? 'Navy Dark' : 'Civic Paper'}
            </button>
          )}
          <button
            type="button"
            onClick={() => setShowSandbox((prev) => !prev)}
            className="px-3.5 py-2 text-xs font-medium border border-cyanledger/35 bg-inset hover:bg-stone text-cyanledger-ink rounded-sm flex items-center gap-2 transition-colors duration-150"
          >
            <SandboxIcon className="w-4 h-4" />
            {showSandbox ? 'Hide Protocol Sandbox' : 'Interactive Protocol Sandbox'}
          </button>
          <button
            type="button"
            onClick={() => setShowRegister(true)}
            className="px-3.5 py-2 text-xs font-medium bg-pine hover:bg-pine-hover text-on-accent rounded-sm transition-colors duration-150"
          >
            Register Identity
          </button>
        </nav>
      </header>

      <main className="max-w-6xl w-full mx-auto my-8 space-y-8">
        {showSandbox && <ProtocolDemo onClose={() => setShowSandbox(false)} />}

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
          {/* Left Editorial Identity & Merkle Architecture */}
          <div className="lg:col-span-7 space-y-6 pt-1 sc-enter">
            <div className="inline-flex items-center gap-2 px-2.5 py-1 bg-pine-soft border border-cyanledger/30 rounded-xs text-[11px] sm:text-xs font-mono text-cyanledger-ink whitespace-nowrap">
              GROTH16 &middot; POSEIDON MERKLE-20 &middot; PBFT QUORUM
            </div>

            <h1 className="sc-hero-title font-semibold text-ink max-w-xl">
              Accountable Digital Governance Built on Verifiable Proof
            </h1>

            <p className="text-base text-ink-secondary max-w-xl leading-relaxed">
              Cast private ballots verified by client-side zero-knowledge proofs, aggregated under threshold
              homomorphic cryptography, and finalized across a Byzantine fault-tolerant validator ledger.
            </p>

            {/* Custom Procedural SVG Merkle Tree & Quorum Seal */}
            <div className="ledger-panel p-5 max-w-xl space-y-3 sc-enter sc-stagger-1">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono border-b border-ink/10 pb-2.5">
                <span className="text-ink-muted">MERKLE ELIGIBILITY &amp; FINALITY TOPOLOGY</span>
                <span className="text-cyanledger-ink">ZERO-KNOWLEDGE</span>
              </div>

              <svg
                viewBox="0 0 520 120"
                className="w-full h-28"
                role="img"
                aria-label="Poseidon Merkle-20 verification tree feeding a PBFT quorum root"
              >
                {/* Edges from root (260) to layer 1 (134, 386) */}
                <line x1="260" y1="32" x2="134" y2="50" stroke="rgb(var(--sc-cyan-ink))" strokeOpacity="0.55" strokeWidth="1.2" />
                <line x1="260" y1="32" x2="386" y2="50" stroke="rgb(var(--sc-cyan-ink))" strokeOpacity="0.55" strokeWidth="1.2" />
                {/* Edges from layer 1 to 4 evenly spaced leaf nodes (71, 197, 323, 449) */}
                <line x1="134" y1="70" x2="71" y2="88" stroke="rgb(var(--sc-blue-ink))" strokeOpacity="0.45" strokeWidth="1" />
                <line x1="134" y1="70" x2="197" y2="88" stroke="rgb(var(--sc-blue-ink))" strokeOpacity="0.45" strokeWidth="1" />
                <line x1="386" y1="70" x2="323" y2="88" stroke="rgb(var(--sc-blue-ink))" strokeOpacity="0.45" strokeWidth="1" />
                <line x1="386" y1="70" x2="449" y2="88" stroke="rgb(var(--sc-blue-ink))" strokeOpacity="0.45" strokeWidth="1" />

                {/* Root node (Gold finality seal) */}
                <rect x="182" y="8" width="156" height="24" rx="2" fill="rgb(var(--sc-stone))" stroke="rgb(var(--sc-cyan-ink))" strokeWidth="1.4" />
                <text x="260" y="23.5" textAnchor="middle" fill="rgb(var(--sc-cyan-ink))" fontSize="9.5" fontFamily="IBM Plex Mono, monospace" fontWeight="600">
                  MERKLE ROOT / PBFT
                </text>

                {/* Intermediate hashes */}
                <rect x="78" y="50" width="112" height="20" rx="2" fill="rgb(var(--sc-stone))" stroke="rgb(var(--sc-blue-ink))" strokeOpacity="0.65" strokeWidth="1" />
                <text x="134" y="63.5" textAnchor="middle" fill="rgb(var(--sc-ink))" fontSize="8.5" fontFamily="IBM Plex Mono, monospace">
                  POSEIDON L19-A
                </text>
                <rect x="330" y="50" width="112" height="20" rx="2" fill="rgb(var(--sc-stone))" stroke="rgb(var(--sc-blue-ink))" strokeOpacity="0.65" strokeWidth="1" />
                <text x="386" y="63.5" textAnchor="middle" fill="rgb(var(--sc-ink))" fontSize="8.5" fontFamily="IBM Plex Mono, monospace">
                  POSEIDON L19-B
                </text>

                {/* 4 evenly spaced, non-overlapping leaf nodes (w=110, gap=16) */}
                {[
                  { x: 16, label: 'AES-256 VAULT', accent: false },
                  { x: 142, label: 'NULLIFIER HASH', accent: false },
                  { x: 268, label: 'GROTH16 SNARK', accent: true },
                  { x: 394, label: 'RECEIPT PROOF', accent: false }
                ].map((leaf) => (
                  <g key={leaf.x}>
                    <rect
                      x={leaf.x}
                      y="88"
                      width="110"
                      height="22"
                      rx="2"
                      fill={leaf.accent ? 'rgb(var(--sc-blue-soft))' : 'rgb(var(--sc-paper))'}
                      stroke={leaf.accent ? 'rgb(var(--sc-blue-ink))' : 'rgb(var(--sc-ink))'}
                      strokeOpacity={leaf.accent ? '0.65' : '0.2'}
                      strokeWidth="1"
                    />
                    <text
                      x={leaf.x + 55}
                      y="102"
                      textAnchor="middle"
                      fill={leaf.accent ? 'rgb(var(--sc-blue-ink))' : 'rgb(var(--sc-ink-secondary))'}
                      fontSize="8"
                      fontFamily="IBM Plex Mono, monospace"
                    >
                      {leaf.label}
                    </text>
                  </g>
                ))}
              </svg>
            </div>
          </div>

          {/* Right Authentication Panel */}
          <section className="lg:col-span-5 ledger-panel p-6 md:p-8 sc-enter sc-stagger-2" aria-labelledby="login-heading">
            <div className="mb-6">
              <div className="text-[11px] font-mono text-cyanledger-ink mb-1">
                VOTER &amp; AUDITOR ACCESS
              </div>
              <h2 id="login-heading" className="font-serif text-2xl font-semibold text-ink">
                Sign In to Governance Node
              </h2>
              <p className="text-xs text-ink-secondary mt-1">
                Authenticate with your registered identifier and passphrase.
              </p>
            </div>

            {error && (
              <div
                id="login-error"
                className="mb-5 p-3.5 bg-crimson-soft border border-crimson/35 text-crimson-ink text-xs font-medium rounded-sm flex items-center gap-2"
                role="alert"
              >
                <AlertIcon className="w-4 h-4 shrink-0" />
                <span>{error}</span>
              </div>
            )}

            <form onSubmit={handleSubmit} className="space-y-4">
              <div>
                <label htmlFor="login-email" className="block text-xs font-medium text-ink-secondary mb-1.5">
                  Registered Email Identifier
                </label>
                <div className="relative">
                  <MailIcon className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-ink-muted" />
                  <input
                    id="login-email"
                    name="email"
                    type="email"
                    placeholder="voter@institution.org"
                    required
                    autoComplete="username"
                    aria-invalid={!!error}
                    aria-describedby={error ? 'login-error' : undefined}
                    className="w-full pl-9 pr-3 py-2.5 bg-paper border border-ink/20 focus:border-pine rounded-sm text-sm text-ink placeholder:text-ink-muted"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                  />
                </div>
              </div>

              <div>
                <label htmlFor="login-password" className="block text-xs font-medium text-ink-secondary mb-1.5">
                  Account Passphrase
                </label>
                <div className="relative">
                  <LockIcon className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-ink-muted" />
                  <input
                    id="login-password"
                    name="password"
                    type="password"
                    placeholder="Enter account passphrase"
                    required
                    autoComplete="current-password"
                    aria-invalid={!!error}
                    aria-describedby={error ? 'login-error' : undefined}
                    className="w-full pl-9 pr-3 py-2.5 bg-paper border border-ink/20 focus:border-pine rounded-sm text-sm text-ink placeholder:text-ink-muted"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                  />
                </div>
              </div>

              <button
                type="submit"
                disabled={isProcessing}
                className="w-full py-2.5 px-4 bg-pine hover:bg-pine-hover text-on-accent rounded-sm font-medium text-sm transition-colors duration-150 disabled:opacity-50 mt-2"
              >
                {isProcessing ? 'Verifying Credentials...' : 'Initialize Session'}
              </button>
            </form>

            <div className="mt-6 pt-5 border-t border-ink/10 flex flex-wrap items-center justify-between gap-2 text-xs">
              <span className="text-ink-secondary">New eligible participant?</span>
              <button
                type="button"
                onClick={() => setShowRegister(true)}
                className="font-semibold text-cyanledger-ink hover:underline"
              >
                Establish New Identity
              </button>
            </div>
          </section>
        </div>

        {/* 8-Step Verifiable Voting Lifecycle Strip */}
        <section className="ledger-panel p-4 md:p-5 sc-enter sc-stagger-3" aria-label="Verifiable ballot lifecycle">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-3 mb-3 border-b border-ink/10 text-xs font-mono">
            <span className="text-ink-muted">END-TO-END BALLOT LIFECYCLE</span>
            <span className="text-pine-ink">SECRET &middot; VERIFIABLE &middot; IMMUTABLE</span>
          </div>
          <ol className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-8 divide-y lg:divide-y-0 lg:divide-x divide-ink/10 text-xs font-mono">
            {JOURNEY_STEPS.map((st) => (
              <li
                key={st.num}
                className="px-3 py-2 flex flex-col gap-0.5"
              >
                <span className="text-[11px] text-cyanledger-ink tabular-figures">{st.num}</span>
                <span className="text-ink font-medium">{st.label}</span>
              </li>
            ))}
          </ol>
        </section>
      </main>

      <footer className="max-w-6xl w-full mx-auto border-t border-ink/12 pt-5 flex flex-wrap items-center justify-between gap-4 text-xs text-ink-muted">
        <span>SecureChain Digital Governance Ledger</span>
        <div className="flex items-center gap-5">
          <a href="/terms" onClick={(e) => { e.preventDefault(); onOpenLegal('tos'); }} className="hover:text-ink underline-offset-4 hover:underline">
            Terms of Service
          </a>
          <a href="/privacy" onClick={(e) => { e.preventDefault(); onOpenLegal('privacy'); }} className="hover:text-ink underline-offset-4 hover:underline">
            Privacy Policy
          </a>
        </div>
      </footer>
    </div>
  );
}
