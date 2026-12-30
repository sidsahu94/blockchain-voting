// frontend/src/components/NetworkStatus.jsx
import { useEffect, useState } from 'react';
import api from '../api/client.js';
import socket from '../utils/socket.js';
import { CpuIcon, DatabaseIcon, ShieldIcon, WifiIcon } from './Icons.jsx';

export default function NetworkStatus() {
  const [clients, setClients] = useState(1);
  const [summary, setSummary] = useState(null);

  useEffect(() => {
    if (!socket.connected) {
      socket.connect();
    }
    const handleMetrics = (data) => {
      if (data?.connectedClients) setClients(data.connectedClients);
    };
    socket.on('NETWORK_METRICS', handleMetrics);

    let active = true;
    const fetchSummary = async () => {
      try {
        const res = await api.get('/system/ledger-summary');
        if (active) setSummary(res.data);
      } catch {
        if (active) setSummary(null);
      }
    };
    fetchSummary();
    const timer = setInterval(fetchSummary, 15000);

    return () => {
      active = false;
      clearInterval(timer);
      socket.off('NETWORK_METRICS', handleMetrics);
      if (socket.connected) {
        socket.disconnect();
      }
    };
  }, []);

  return (
    <section className="ledger-panel p-5 space-y-5" aria-label="Network Telemetry">
      <div className="flex items-center justify-between border-b border-ink/10 pb-3.5">
        <div className="flex items-center gap-2.5">
          <WifiIcon className="w-4 h-4 text-cyanledger-ink" />
          <h2 className="text-xs font-mono font-semibold text-ink uppercase">Network Telemetry</h2>
        </div>
        <span className="text-xs font-mono px-2 py-0.5 bg-pine-soft text-cyanledger-ink border border-cyanledger/30 rounded-xs">
          PBFT 2f+1
        </span>
      </div>

      {/* Cryptographic PBFT Quorum Mesh Diagram */}
      <div className="ledger-subpanel p-3.5 space-y-2.5">
        <div className="flex items-center justify-between text-xs font-mono text-ink-muted">
          <span>VALIDATOR QUORUM</span>
          <span className="text-cyanledger-ink">4/4 ONLINE</span>
        </div>
        <svg viewBox="0 0 220 96" className="w-full h-24" role="img" aria-label="4-node PBFT consensus quorum mesh">
          <line x1="42" y1="24" x2="178" y2="24" stroke="rgb(var(--sc-cyan-ink))" strokeOpacity="0.35" strokeWidth="1.2" />
          <line x1="42" y1="24" x2="42" y2="74" stroke="rgb(var(--sc-cyan-ink))" strokeOpacity="0.35" strokeWidth="1.2" />
          <line x1="178" y1="24" x2="178" y2="74" stroke="rgb(var(--sc-cyan-ink))" strokeOpacity="0.35" strokeWidth="1.2" />
          <line x1="42" y1="74" x2="178" y2="74" stroke="rgb(var(--sc-cyan-ink))" strokeOpacity="0.35" strokeWidth="1.2" />
          <line x1="42" y1="24" x2="178" y2="74" stroke="rgb(var(--sc-blue-ink))" strokeOpacity="0.25" strokeWidth="1" strokeDasharray="3 3" />
          <line x1="178" y1="24" x2="42" y2="74" stroke="rgb(var(--sc-blue-ink))" strokeOpacity="0.25" strokeWidth="1" strokeDasharray="3 3" />

          <rect x="20" y="10" width="44" height="26" rx="2" fill="rgb(var(--sc-inset))" stroke="rgb(var(--sc-cyan-ink))" strokeWidth="1.2" />
          <text x="42" y="26" textAnchor="middle" fill="rgb(var(--sc-ink))" fontSize="9" fontFamily="IBM Plex Mono, monospace">N0 PRI</text>

          <rect x="156" y="10" width="44" height="26" rx="2" fill="rgb(var(--sc-inset))" stroke="rgb(var(--sc-blue-ink))" strokeOpacity="0.55" strokeWidth="1" />
          <text x="178" y="26" textAnchor="middle" fill="rgb(var(--sc-ink))" fontSize="9" fontFamily="IBM Plex Mono, monospace">N1 VAL</text>

          <rect x="20" y="60" width="44" height="26" rx="2" fill="rgb(var(--sc-inset))" stroke="rgb(var(--sc-blue-ink))" strokeOpacity="0.55" strokeWidth="1" />
          <text x="42" y="76" textAnchor="middle" fill="rgb(var(--sc-ink))" fontSize="9" fontFamily="IBM Plex Mono, monospace">N2 VAL</text>

          <rect x="156" y="60" width="44" height="26" rx="2" fill="rgb(var(--sc-inset))" stroke="rgb(var(--sc-blue-ink))" strokeOpacity="0.55" strokeWidth="1" />
          <text x="178" y="76" textAnchor="middle" fill="rgb(var(--sc-ink))" fontSize="9" fontFamily="IBM Plex Mono, monospace">N3 VAL</text>
        </svg>
      </div>

      <div className="space-y-1">
        <div className="text-[11px] font-mono text-ink-muted">CONNECTED SESSIONS</div>
        <div className="text-3xl font-mono font-semibold text-ink tabular-figures">
          {clients}
        </div>
      </div>

      <div className="divide-y divide-ink/10 border-t border-ink/10 text-xs">
        <div className="flex items-center justify-between py-2.5">
          <span className="flex items-center gap-2 text-ink-secondary font-medium">
            <ShieldIcon className="w-3.5 h-3.5 text-cyanledger-ink" />
            Block Height
          </span>
          <span className="font-mono text-[11px] text-ink font-semibold tabular-figures">
            {summary?.blockHeight !== null && summary?.blockHeight !== undefined ? summary.blockHeight : 'OFFLINE'}
          </span>
        </div>

        <div className="flex items-center justify-between py-2.5">
          <span className="flex items-center gap-2 text-ink-secondary font-medium">
            <DatabaseIcon className="w-3.5 h-3.5 text-cyanledger-ink" />
            Mined / Pending
          </span>
          <span className="font-mono text-[11px] text-ink font-semibold tabular-figures">
            {summary?.database === 'connected'
              ? `${summary.minedVotes} / ${summary.pendingVotes}`
              : 'DEGRADED'}
          </span>
        </div>

        <div className="flex items-center justify-between py-2.5">
          <span className="flex items-center gap-2 text-ink-secondary font-medium">
            <CpuIcon className="w-3.5 h-3.5 text-cyanledger-ink" />
            Groth16 Engine
          </span>
          <span className="font-mono text-[11px] text-pine-ink font-semibold">ACTIVE</span>
        </div>
      </div>

      {summary?.latestBlock?.merkleRoot && (
        <div className="pt-2 border-t border-ink/10 text-[11px] font-mono space-y-1">
          <div className="text-ink-muted">LATEST MERKLE ROOT</div>
          <div className="text-ink truncate" title={summary.latestBlock.merkleRoot}>
            {summary.latestBlock.merkleRoot}
          </div>
        </div>
      )}

      <div className="pt-3 border-t border-ink/10 flex items-center justify-between text-xs font-mono">
        <span className="text-ink-muted">STATUS</span>
        <span className="inline-flex items-center gap-1.5 text-cyanledger-ink font-semibold">
          <span className="w-2 h-2 bg-cyanledger rounded-xs" />
          ONLINE
        </span>
      </div>
    </section>
  );
}
