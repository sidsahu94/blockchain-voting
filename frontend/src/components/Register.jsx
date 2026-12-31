// frontend/src/components/Register.jsx
import { useState, useContext, useRef, useEffect } from 'react';
import { AuthContext } from '../context/AuthContext.jsx';
import Tesseract from 'tesseract.js';
import { generateKeyPair } from '../utils/crypto.js';
import { encryptAndStoreKey } from '../utils/vault.js';
import { triggerNativeBiometrics } from '../utils/webAuthn.js';
import {
  AlertIcon,
  CameraIcon,
  CheckIcon,
  ChevronLeftIcon,
  FingerprintIcon,
  LockIcon,
  MailIcon,
  ShieldIcon,
  UploadIcon,
  UserIcon
} from './Icons.jsx';

export default function Register({ onOpenLegal, theme, onToggleTheme }) {
  const { register, setShowRegister } = useContext(AuthContext);

  const [step, setStep] = useState(1);
  const [error, setError] = useState('');
  const [isProcessing, setIsProcessing] = useState(false);
  const [success, setSuccess] = useState(false);

  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [photoUrl, setPhotoUrl] = useState('');
  const [pin, setPin] = useState('');
  const [adminCode, setAdminCode] = useState('');
  const [biometricBound, setBiometricBound] = useState(false);
  const [acceptedLegal, setAcceptedLegal] = useState(false);

  const [inviteToken, setInviteToken] = useState(null);
  const [sponsorName, setSponsorName] = useState('');
  const [docVerified, setDocVerified] = useState(false);
  const [isVerifyingDoc, setIsVerifyingDoc] = useState(false);

  const fileInputRef = useRef(null);
  const docInputRef = useRef(null);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const token = params.get('family_invite');
    if (token) {
      setInviteToken(token);
      try {
        const payload = JSON.parse(atob(token.split('.')[1]));
        setSponsorName(payload.sponsor_name);
      } catch {
        console.error('Invalid invite token');
      }
    }
  }, []);

  const handleNext = () => {
    setError('');
    if (step === 1 && (!fullName || !email || !password)) {
      return setError('All primary identity fields are required.');
    }
    if (step === 1 && password.length < 8) {
      return setError('Account password must be at least 8 characters.');
    }
    if (step === 2 && inviteToken && !docVerified) {
      return setError('Household KYC document must be verified.');
    }
    if (step === 3 && pin.length < 12) {
      return setError('Local Vault Passphrase must be at least 12 characters.');
    }
    setStep((s) => s + 1);
  };

  const handlePrev = () => {
    setError('');
    setStep((s) => s - 1);
  };

  const handlePhotoUpload = (e) => {
    const file = e.target.files[0];
    if (file) {
      const reader = new FileReader();
      reader.onloadend = () => setPhotoUrl(reader.result);
      reader.readAsDataURL(file);
    }
  };

  const handleDocUpload = (e) => {
    const file = e.target.files[0];
    if (file) {
      const reader = new FileReader();
      reader.onloadend = () => {
        verifyHouseholdDocument(reader.result);
      };
      reader.readAsDataURL(file);
    }
  };

  const verifyHouseholdDocument = async (base64Doc) => {
    setIsVerifyingDoc(true);
    setError('');
    try {
      const { data: { text } } = await Tesseract.recognize(base64Doc, 'eng', {
        logger: (m) => console.log(`Edge OCR Progress: ${Math.round(m.progress * 100)}%`)
      });

      const documentText = text.toLowerCase();
      const sponsorFound = documentText.includes(sponsorName.toLowerCase());
      const applicantFirstName = fullName.split(' ')[0].toLowerCase();
      const applicantFound = documentText.includes(applicantFirstName);

      if (sponsorFound && applicantFound) {
        setDocVerified(true);
      } else {
        setError(`Verification failed: Could not locate both "${sponsorName}" and "${applicantFirstName}" on this document.`);
      }
    } catch {
      setError('Document OCR analysis failed. Please upload a clearer image.');
    } finally {
      setIsVerifyingDoc(false);
    }
  };

  const handleBiometricTrigger = async () => {
    try {
      await triggerNativeBiometrics(email || 'User');
      setBiometricBound(true);
    } catch (err) {
      setError(err.message);
    }
  };

  const handleRegister = async () => {
    if (pin.length < 12) {
      return setError('Local Vault Passphrase must be at least 12 characters.');
    }
    if (!acceptedLegal) {
      return setError('You must acknowledge the Terms of Service and Privacy Policy.');
    }
    setError('');
    setIsProcessing(true);
    try {
      const keys = await generateKeyPair();
      await encryptAndStoreKey(keys.privateKey, pin);
      await register(fullName, email, password, keys.publicKey, photoUrl, adminCode, inviteToken);
      setSuccess(true);
      setTimeout(() => setShowRegister(false), 2500);
    } catch (err) {
      setError(err.response?.data?.error || 'Registration failed.');
      setIsProcessing(false);
    }
  };

  if (success) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-paper p-4">
        <div className="ledger-panel p-8 md:p-10 text-center max-w-md w-full space-y-4">
          <div className="w-12 h-12 mx-auto bg-pine-soft border border-pine/30 rounded-sm flex items-center justify-center text-pine">
            <CheckIcon className="w-6 h-6" />
          </div>
          <h1 className="text-xl font-semibold text-ink">Identity Registered</h1>
          <p className="text-sm text-ink-secondary">
            Your private ballot key has been encrypted in the device vault. Returning to sign-in.
          </p>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-paper text-ink flex flex-col justify-between px-4 py-6 md:px-8 md:py-8">
      <header className="max-w-3xl w-full mx-auto flex items-center justify-between border-b border-ink/15 pb-4">
        <div className="flex items-center gap-3">
          <div className="w-8 h-8 bg-pine text-on-accent rounded-sm flex items-center justify-center">
            <ShieldIcon className="w-4 h-4" />
          </div>
          <span className="text-sm font-semibold text-ink">SecureChain Onboarding</span>
        </div>
        <div className="flex items-center gap-3">
          {onToggleTheme && (
            <button
              type="button"
              onClick={onToggleTheme}
              aria-label={theme === 'light' ? 'Navy Dark theme' : 'Civic Paper theme'}
              className="px-2.5 py-1.5 text-xs font-mono border border-ink/20 bg-inset hover:bg-stone text-ink-secondary hover:text-ink rounded-sm transition-colors duration-150"
            >
              {theme === 'light' ? 'Navy Dark' : 'Civic Paper'}
            </button>
          )}
          <button
            type="button"
            onClick={() => setShowRegister(false)}
            className="text-xs font-medium text-pine-ink hover:underline"
          >
            Back to Sign In
          </button>
        </div>
      </header>

      <main className="max-w-xl w-full mx-auto my-8">
        <section className="ledger-panel overflow-hidden" aria-labelledby="onboarding-title">
          <div className="w-full h-1 bg-stone">
            <div
              className="h-full bg-pine transition-[width] duration-200"
              style={{ width: `${(step / 3) * 100}%` }}
            />
          </div>

          <form onSubmit={(e) => e.preventDefault()} className="p-6 md:p-8 space-y-6">
            <div className="sr-only" aria-hidden="true">
              <label htmlFor="hidden-username">Username</label>
              <input id="hidden-username" name="hidden-username" type="text" autoComplete="username" value={email} readOnly tabIndex="-1" />
            </div>

            <div className="flex items-center justify-between gap-4 border-b border-ink/10 pb-4">
              <div className="flex items-center gap-3">
                {step > 1 && (
                  <button
                    type="button"
                    onClick={handlePrev}
                    aria-label="Previous step"
                    className="p-1.5 border border-ink/20 bg-stone hover:bg-ink/10 rounded-sm text-ink transition-colors duration-150"
                  >
                    <ChevronLeftIcon className="w-4 h-4" />
                  </button>
                )}
                <h1 id="onboarding-title" className="font-serif text-xl font-semibold text-ink">
                  Establish Cryptographic Identity
                </h1>
              </div>
              <span className="text-xs font-mono text-ink-muted tabular-figures" aria-live="polite">
                STEP {step} OF 3
              </span>
            </div>

            <ol className="grid grid-cols-3 divide-x divide-ink/10 border-b border-ink/10 pb-3 text-[11px] font-mono">
              {[
                { id: 1, label: '01 Identity' },
                { id: 2, label: '02 Verification' },
                { id: 3, label: '03 Vault' }
              ].map((s) => (
                <li
                  key={s.id}
                  aria-current={step === s.id ? 'step' : undefined}
                  className={`px-2 first:pl-0 ${
                    step === s.id
                      ? 'text-cyanledger-ink font-semibold'
                      : step > s.id
                      ? 'text-pine-ink'
                      : 'text-ink-muted'
                  }`}
                >
                  {s.label}
                </li>
              ))}
            </ol>

            {error && (
              <div className="p-3.5 bg-crimson-soft border border-crimson/35 text-crimson-ink text-xs font-medium rounded-sm flex items-center gap-2" role="alert">
                <AlertIcon className="w-4 h-4 shrink-0" />
                <span>{error}</span>
              </div>
            )}

            {step === 1 && (
              <div className="space-y-4">
                <div>
                  <label htmlFor="reg-name" className="block text-xs font-medium text-ink-secondary mb-1.5">
                    Legal Full Name
                  </label>
                  <div className="relative">
                    <UserIcon className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-ink-muted" />
                    <input
                      id="reg-name"
                      name="fullName"
                      type="text"
                      placeholder="Full legal name"
                      value={fullName}
                      onChange={(e) => setFullName(e.target.value)}
                      className="w-full pl-9 pr-3 py-2.5 bg-paper border border-ink/20 focus:border-pine rounded-sm text-sm text-ink"
                    />
                  </div>
                </div>

                <div>
                  <label htmlFor="reg-email" className="block text-xs font-medium text-ink-secondary mb-1.5">
                    Email Address
                  </label>
                  <div className="relative">
                    <MailIcon className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-ink-muted" />
                    <input
                      id="reg-email"
                      name="email"
                      type="email"
                      placeholder="name@institution.org"
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      autoComplete="email"
                      className="w-full pl-9 pr-3 py-2.5 bg-paper border border-ink/20 focus:border-pine rounded-sm text-sm text-ink"
                    />
                  </div>
                </div>

                <div>
                  <label htmlFor="reg-password" className="block text-xs font-medium text-ink-secondary mb-1.5">
                    Account Password (minimum 8 characters)
                  </label>
                  <div className="relative">
                    <LockIcon className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-ink-muted" />
                    <input
                      id="reg-password"
                      name="password"
                      type="password"
                      placeholder="Create account password"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      autoComplete="new-password"
                      className="w-full pl-9 pr-3 py-2.5 bg-paper border border-ink/20 focus:border-pine rounded-sm text-sm text-ink"
                    />
                  </div>
                </div>
              </div>
            )}

            {step === 2 && (
              <div className="space-y-6">
                <div className="flex flex-col items-center gap-3">
                  <button
                    type="button"
                    aria-label="Upload profile photo"
                    onClick={() => fileInputRef.current?.click()}
                    className="w-28 h-28 rounded-sm border border-ink/25 bg-stone overflow-hidden flex flex-col justify-center items-center hover:border-pine transition-colors duration-150"
                  >
                    {photoUrl ? (
                      <img src={photoUrl} alt="Profile preview" className="w-full h-full object-cover" />
                    ) : (
                      <>
                        <CameraIcon className="w-6 h-6 text-ink-secondary mb-1" />
                        <span className="text-[11px] font-medium text-ink-secondary">Upload Portrait</span>
                      </>
                    )}
                    <input type="file" ref={fileInputRef} className="hidden" accept="image/*" onChange={handlePhotoUpload} />
                  </button>
                  <span className="text-xs text-ink-muted">Optional institutional passport portrait</span>
                </div>

                {inviteToken ? (
                  <div className="ledger-subpanel p-4 space-y-3 text-center">
                    <h2 className="text-xs font-mono font-semibold text-ink uppercase">
                      Household Sponsorship KYC
                    </h2>
                    <p className="text-xs text-ink-secondary">
                      Sponsor: {sponsorName}. Upload a shared household record showing both names.
                    </p>
                    {!docVerified ? (
                      <button
                        type="button"
                        onClick={() => docInputRef.current?.click()}
                        disabled={isVerifyingDoc}
                        className="w-full py-3 px-4 border border-dashed border-ink/30 bg-inset hover:bg-paper text-xs font-medium text-ink rounded-sm flex items-center justify-center gap-2 transition-colors duration-150"
                      >
                        <UploadIcon className="w-4 h-4 text-pine" />
                        {isVerifyingDoc ? 'Running Local OCR...' : 'Verify Household Document'}
                      </button>
                    ) : (
                      <div className="p-2.5 bg-pine-soft border border-pine/30 text-pine-ink text-xs font-medium rounded-sm flex items-center justify-center gap-2">
                        <CheckIcon className="w-4 h-4" />
                        Document Verified
                      </div>
                    )}
                    <input type="file" ref={docInputRef} className="hidden" accept="image/*" onChange={handleDocUpload} />
                  </div>
                ) : (
                  <div>
                    <label htmlFor="admin-code" className="block text-xs font-medium text-ink-secondary mb-1.5">
                      Administrator Passcode (Optional)
                    </label>
                    <input
                      id="admin-code"
                      name="adminCode"
                      type="password"
                      placeholder="Leave blank for standard voter clearance"
                      value={adminCode}
                      onChange={(e) => setAdminCode(e.target.value)}
                      autoComplete="off"
                      className="w-full px-3 py-2.5 bg-paper border border-ink/20 focus:border-pine rounded-sm text-sm text-ink"
                    />
                  </div>
                )}
              </div>
            )}

            {step === 3 && (
              <div className="space-y-5">
                <div className="ledger-subpanel p-4 space-y-2">
                  <label htmlFor="local-pin" className="block text-xs font-semibold text-ink">
                    Local AES-GCM Vault Passphrase (12+ Characters)
                  </label>
                  <p className="text-xs text-ink-secondary">
                    Used locally in your browser to encrypt your private signing key. Never transmitted to servers.
                  </p>
                  <input
                    id="local-pin"
                    name="pin"
                    type="password"
                    placeholder="Minimum 12 characters"
                    value={pin}
                    onChange={(e) => setPin(e.target.value)}
                    autoComplete="off"
                    className="w-full px-3 py-2.5 bg-inset border border-ink/25 focus:border-pine rounded-sm text-sm font-mono text-ink"
                  />
                </div>

                {!biometricBound ? (
                  <div className="space-y-2.5">
                    <button
                      type="button"
                      onClick={handleBiometricTrigger}
                      className="w-full py-3 px-4 bg-pine-soft border border-pine/30 hover:bg-pine/15 text-pine-ink rounded-sm font-medium text-xs flex items-center justify-center gap-2 transition-colors duration-150"
                    >
                      <FingerprintIcon className="w-4 h-4" />
                      Bind Hardware Authenticator (WebAuthn)
                    </button>
                    <button
                      type="button"
                      onClick={() => setBiometricBound(true)}
                      className="w-full py-2 text-xs text-ink-secondary hover:text-ink underline"
                    >
                      Skip hardware binding for browser passphrase mode
                    </button>
                  </div>
                ) : (
                  <div className="p-3 bg-pine-soft border border-pine/30 rounded-sm text-xs font-medium text-pine-ink flex items-center justify-center gap-2" aria-live="polite">
                    <CheckIcon className="w-4 h-4" />
                    Device authorization configured
                  </div>
                )}

                <label className="flex items-start gap-2.5 text-xs text-ink-secondary cursor-pointer pt-1">
                  <input
                    type="checkbox"
                    checked={acceptedLegal}
                    onChange={(e) => setAcceptedLegal(e.target.checked)}
                    className="mt-0.5 accent-pine"
                  />
                  <span>
                    I acknowledge the{' '}
                    <button type="button" onClick={() => onOpenLegal('tos')} className="text-pine-ink font-medium underline">
                      Terms of Service
                    </button>{' '}
                    and{' '}
                    <button type="button" onClick={() => onOpenLegal('privacy')} className="text-pine-ink font-medium underline">
                      Privacy Policy
                    </button>
                    .
                  </span>
                </label>
              </div>
            )}

            <div className="pt-4 border-t border-ink/10 flex items-center justify-between gap-4">
              {step < 3 ? (
                <button
                  type="button"
                  onClick={handleNext}
                  disabled={step === 2 && inviteToken && !docVerified}
                  className="w-full py-2.5 px-4 bg-pine hover:bg-pine-hover text-on-accent rounded-sm font-medium text-sm disabled:opacity-50 transition-colors duration-150"
                >
                  Continue to Step {step + 1}
                </button>
              ) : (
                <button
                  type="button"
                  onClick={handleRegister}
                  disabled={isProcessing || !biometricBound || !acceptedLegal}
                  className="w-full py-2.5 px-4 bg-pine hover:bg-pine-hover text-on-accent rounded-sm font-medium text-sm disabled:opacity-50 flex items-center justify-center gap-2 transition-colors duration-150"
                >
                  <ShieldIcon className="w-4 h-4" />
                  {isProcessing ? 'Generating Keys & Encrypting Vault...' : 'Finalize Identity'}
                </button>
              )}
            </div>
          </form>
        </section>
      </main>

      <footer className="max-w-3xl w-full mx-auto border-t border-ink/15 pt-4 flex flex-wrap items-center justify-between gap-4 text-xs text-ink-muted">
        <span>SecureChain Onboarding</span>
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
