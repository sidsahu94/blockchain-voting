// frontend/src/components/Settings.jsx
import { useContext, useRef, useState } from 'react';
import { AlertIcon, DownloadIcon, LockIcon, TrashIcon, UploadIcon } from './Icons.jsx';
import { AuthContext } from '../context/AuthContext.jsx';
import api from '../api/client.js';

export default function Settings() {
  const { user, logout } = useContext(AuthContext);
  const [isWiping, setIsWiping] = useState(false);
  const [requireBiometrics, setRequireBiometrics] = useState(
    () => localStorage.getItem('sc_pref_biometrics') !== 'false'
  );
  const [networkAlerts, setNetworkAlerts] = useState(
    () => localStorage.getItem('sc_pref_alerts') === 'true'
  );
  const [statusMessage, setStatusMessage] = useState('');
  const importRef = useRef(null);

  const toggleBiometrics = () => {
    const next = !requireBiometrics;
    setRequireBiometrics(next);
    localStorage.setItem('sc_pref_biometrics', String(next));
  };

  const toggleAlerts = () => {
    const next = !networkAlerts;
    setNetworkAlerts(next);
    localStorage.setItem('sc_pref_alerts', String(next));
  };

  const handleWipeVault = async () => {
    if (
      window.confirm(
        'WARNING: This will permanently delete your encrypted private key from this device. You will need your backup to vote. Proceed?'
      )
    ) {
      setIsWiping(true);
      try {
        localStorage.removeItem('sc_vault');
        await api.post('/auth/logout');
        logout();
      } catch (err) {
        console.error('Failed to cleanly wipe session', err);
        logout();
      }
    }
  };

  const handleExportVault = () => {
    const vaultData = localStorage.getItem('sc_vault');
    if (!vaultData) {
      setStatusMessage('No encrypted local vault found in browser storage.');
      return;
    }

    const blob = new Blob([vaultData], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `securechain_passport_${user.name.replace(/\s+/g, '_')}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    setStatusMessage('Encrypted cryptographic passport exported.');
  };

  const handleImportVault = (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      try {
        const parsed = JSON.parse(String(reader.result));
        if (!parsed?.salt || !parsed?.iv || !parsed?.data) {
          throw new Error('Invalid vault structure');
        }
        localStorage.setItem('sc_vault', JSON.stringify(parsed));
        setStatusMessage('Encrypted cryptographic passport restored to this browser.');
      } catch {
        setStatusMessage('Invalid passport backup file. Expected { salt, iv, data } JSON.');
      }
    };
    reader.readAsText(file);
    e.target.value = '';
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 items-start">
      <section className="ledger-panel p-6 space-y-5">
        <div className="flex items-center gap-2.5 border-b border-ink/10 pb-4">
          <LockIcon className="w-5 h-5 text-pine" />
          <h2 className="text-lg font-semibold text-ink">Security Preferences</h2>
        </div>

        {statusMessage && (
          <div className="p-3 bg-stone border border-ink/15 rounded-sm text-xs text-ink" role="status">
            {statusMessage}
          </div>
        )}

        <div className="space-y-3">
          <div className="flex items-center justify-between p-4 ledger-subpanel gap-4">
            <div>
              <div className="text-sm font-medium text-ink">Require WebAuthn for Ballot Signing</div>
              <div className="text-xs text-ink-secondary">Enforce local platform authenticator challenge</div>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={requireBiometrics}
              aria-label="Require WebAuthn for ballot signing"
              onClick={toggleBiometrics}
              className={`px-3 py-1.5 rounded-xs text-xs font-mono border transition-colors duration-150 ${
                requireBiometrics
                  ? 'bg-pine text-on-accent border-pine'
                  : 'bg-inset text-ink-secondary border-ink/20'
              }`}
            >
              {requireBiometrics ? 'ENABLED' : 'DISABLED'}
            </button>
          </div>

          <div className="flex items-center justify-between p-4 ledger-subpanel gap-4">
            <div>
              <div className="text-sm font-medium text-ink">Finality Alerts</div>
              <div className="text-xs text-ink-secondary">Notify upon PBFT block confirmation</div>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={networkAlerts}
              aria-label="Toggle finality alerts"
              onClick={toggleAlerts}
              className={`px-3 py-1.5 rounded-xs text-xs font-mono border transition-colors duration-150 ${
                networkAlerts
                  ? 'bg-pine text-on-accent border-pine'
                  : 'bg-inset text-ink-secondary border-ink/20'
              }`}
            >
              {networkAlerts ? 'ENABLED' : 'DISABLED'}
            </button>
          </div>

          <button
            type="button"
            onClick={handleExportVault}
            className="w-full flex items-center justify-between p-4 bg-inset hover:bg-stone border border-ink/20 rounded-sm text-left transition-colors duration-150"
          >
            <div>
              <div className="text-sm font-semibold text-ink">Export Encrypted Passport Backup</div>
              <div className="text-xs text-ink-secondary">Download AES-GCM encrypted key file</div>
            </div>
            <DownloadIcon className="w-4 h-4 text-pine shrink-0" />
          </button>

          <button
            type="button"
            onClick={() => importRef.current?.click()}
            className="w-full flex items-center justify-between p-4 bg-inset hover:bg-stone border border-ink/20 rounded-sm text-left transition-colors duration-150"
          >
            <div>
              <div className="text-sm font-semibold text-ink">Import Passport Backup</div>
              <div className="text-xs text-ink-secondary">Restore encrypted local vault from JSON backup</div>
            </div>
            <UploadIcon className="w-4 h-4 text-pine shrink-0" />
            <input
              ref={importRef}
              type="file"
              accept="application/json,.json"
              className="hidden"
              aria-label="Import encrypted passport JSON"
              onChange={handleImportVault}
            />
          </button>
        </div>
      </section>

      <section className="ledger-panel p-6 space-y-5 border-crimson/35">
        <div className="flex items-center gap-2.5 border-b border-ink/10 pb-4">
          <AlertIcon className="w-5 h-5 text-crimson" />
          <h2 className="text-lg font-semibold text-crimson-ink">Device & Identity Revocation</h2>
        </div>

        <div className="space-y-4">
          <div className="p-4 bg-crimson-soft border border-crimson/30 rounded-sm space-y-3">
            <h3 className="text-sm font-semibold text-crimson-ink">Revoke Local Device Vault</h3>
            <p className="text-xs text-ink-secondary leading-relaxed">
              Removes your encrypted private key from local browser storage and ends this session. You must restore
              from your backup file to sign future ballots.
            </p>
            <button
              type="button"
              onClick={handleWipeVault}
              disabled={isWiping}
              className="px-4 py-2 bg-crimson hover:bg-crimson-ink text-on-accent rounded-sm text-xs font-medium disabled:opacity-50 transition-colors duration-150"
            >
              {isWiping ? 'Clearing Local Storage...' : 'Wipe Local Vault'}
            </button>
          </div>

          <div className="p-4 ledger-subpanel space-y-3">
            <h3 className="text-sm font-semibold text-ink">Terminate Network Identity</h3>
            <p className="text-xs text-ink-secondary leading-relaxed">
              Removes your account record while preserving historical zero-knowledge commitments anchored to the
              ledger.
            </p>
            <button
              type="button"
              onClick={() => setStatusMessage('Identity termination requires multi-signature administrator clearance.')}
              className="px-4 py-2 bg-inset hover:bg-crimson-soft text-crimson-ink border border-crimson/35 rounded-sm text-xs font-medium flex items-center gap-2 transition-colors duration-150"
            >
              <TrashIcon className="w-3.5 h-3.5" />
              Request Identity Termination
            </button>
          </div>
        </div>
      </section>
    </div>
  );
}
