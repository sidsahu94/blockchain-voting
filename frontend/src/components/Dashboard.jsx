// frontend/src/components/Dashboard.jsx
import { useContext, useState } from 'react';
import { AuthContext } from '../context/AuthContext.jsx';
import VoterDashboard from './VoterDashboard.jsx';
import AdminCommandCenter from './AdminCommandCenter.jsx';
import TallyExplorer from './TallyExplorer.jsx';
import BlockchainExplorer from './BlockchainExplorer.jsx';
import Profile from './Profile.jsx';
import Settings from './Settings.jsx';
import NetworkStatus from './NetworkStatus.jsx';
import FamilyVault from './FamilyVault.jsx';
import ProtocolDemo from './ProtocolDemo.jsx';
import {
  ChartIcon,
  DatabaseIcon,
  LogoutIcon,
  SandboxIcon,
  ServerIcon,
  SettingsIcon,
  ShieldIcon,
  UserIcon,
  UsersIcon,
  VoteIcon
} from './Icons.jsx';

export default function Dashboard({ onOpenLegal, theme, onToggleTheme }) {
  const { user, logout } = useContext(AuthContext);
  const [activeTab, setActiveTab] = useState(user?.role === 'admin' ? 'admin' : 'voter');

  if (!user) return null;

  const navItems = [
    ...(user.role === 'admin' ? [{ id: 'admin', label: 'Admin', Icon: ServerIcon }] : []),
    { id: 'voter', label: 'Directives', Icon: VoteIcon },
    { id: 'chain', label: 'Chain', Icon: DatabaseIcon },
    { id: 'explorer', label: 'Results', Icon: ChartIcon },
    { id: 'family', label: 'Household', Icon: UsersIcon },
    { id: 'sandbox', label: 'Sandbox', Icon: SandboxIcon },
    { id: 'profile', label: 'Passport', Icon: UserIcon },
    { id: 'settings', label: 'System', Icon: SettingsIcon }
  ];

  return (
    <div className="min-h-screen bg-paper text-ink flex flex-col">
      <header className="border-b border-ink/15 bg-inset">
        <div className="max-w-7xl mx-auto px-4 md:px-8 py-4 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3.5">
            <div className="w-9 h-9 bg-pine text-on-accent rounded-sm flex items-center justify-center">
              <ShieldIcon className="w-5 h-5" />
            </div>
            <div>
              <h1 className="font-serif text-xl font-semibold text-ink leading-none">SecureChain</h1>
              <div className="flex items-center gap-2.5 mt-1 text-xs font-mono text-ink-muted">
                <span className="inline-flex items-center gap-1.5 text-pine-ink font-medium">
                  <span className="w-1.5 h-1.5 bg-pine rounded-xs" />
                  NODE ONLINE
                </span>
                <span>/</span>
                <span>{user.name}</span>
              </div>
            </div>
          </div>

          <div className="flex items-center gap-3">
            {onToggleTheme && (
              <button
                type="button"
                onClick={onToggleTheme}
                aria-label={theme === 'light' ? 'Navy Dark theme' : 'Civic Paper theme'}
                className="px-2.5 py-1.5 text-xs font-mono border border-ink/20 bg-stone hover:bg-paper text-ink-secondary hover:text-ink rounded-sm transition-colors duration-150"
              >
                {theme === 'light' ? 'Navy Dark' : 'Paper'}
              </button>
            )}
            <nav className="hidden lg:flex items-center gap-1 bg-stone p-1 rounded-sm border border-ink/15" aria-label="Main sections">
              {navItems.map((item) => {
                const isActive = activeTab === item.id;
                const NavIcon = item.Icon;
                return (
                  <button
                    key={item.id}
                    type="button"
                    aria-current={isActive ? 'page' : undefined}
                    onClick={() => setActiveTab(item.id)}
                    className={`flex items-center gap-2 px-3 py-1.5 rounded-xs text-xs font-medium transition-colors duration-150 ${
                      isActive
                        ? 'bg-pine text-on-accent'
                        : 'text-ink-secondary hover:text-ink hover:bg-paper'
                    }`}
                  >
                    <NavIcon className="w-4 h-4" />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </nav>

            <button
              type="button"
              onClick={logout}
              className="px-3.5 py-2 bg-inset hover:bg-crimson-soft text-crimson-ink border border-crimson/30 rounded-sm text-xs font-medium flex items-center gap-1.5 transition-colors duration-150"
            >
              <LogoutIcon className="w-4 h-4" />
              <span>Disconnect</span>
            </button>
          </div>
        </div>

        {/* Responsive horizontal navigation for mobile / tablet viewports */}
        <nav className="lg:hidden border-t border-ink/10 bg-stone px-4 py-2 flex items-center gap-1.5 overflow-x-auto" aria-label="Mobile sections">
          {navItems.map((item) => {
            const isActive = activeTab === item.id;
            const NavIcon = item.Icon;
            return (
              <button
                key={item.id}
                type="button"
                aria-current={isActive ? 'page' : undefined}
                onClick={() => setActiveTab(item.id)}
                className={`flex items-center gap-1.5 px-3 py-1.5 rounded-xs text-xs font-medium whitespace-nowrap transition-colors duration-150 ${
                  isActive
                    ? 'bg-pine text-on-accent'
                    : 'text-ink-secondary hover:text-ink bg-inset border border-ink/10'
                }`}
              >
                <NavIcon className="w-3.5 h-3.5" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>
      </header>

      <main className="max-w-7xl w-full mx-auto px-4 md:px-8 py-6 md:py-8 flex-1 grid grid-cols-1 lg:grid-cols-4 gap-6 items-start">
        <div className="lg:col-span-3">
          {activeTab === 'admin' && <AdminCommandCenter />}
          {activeTab === 'voter' && <VoterDashboard />}
          {activeTab === 'chain' && <BlockchainExplorer />}
          {activeTab === 'explorer' && <TallyExplorer />}
          {activeTab === 'family' && <FamilyVault />}
          {activeTab === 'sandbox' && <ProtocolDemo />}
          {activeTab === 'profile' && <Profile />}
          {activeTab === 'settings' && <Settings />}
        </div>

        <aside className="lg:col-span-1">
          <NetworkStatus />
        </aside>
      </main>

      <footer className="max-w-7xl w-full mx-auto px-4 md:px-8 py-5 border-t border-ink/15 flex flex-wrap items-center justify-between gap-4 text-xs text-ink-muted">
        <span>SecureChain Institutional Voting Ledger</span>
        <div className="flex items-center gap-5">
          <a
            href="/terms"
            onClick={(e) => {
              e.preventDefault();
              onOpenLegal('tos');
            }}
            className="hover:text-ink underline-offset-4 hover:underline"
          >
            Terms of Service
          </a>
          <a
            href="/privacy"
            onClick={(e) => {
              e.preventDefault();
              onOpenLegal('privacy');
            }}
            className="hover:text-ink underline-offset-4 hover:underline"
          >
            Privacy Policy
          </a>
        </div>
      </footer>
    </div>
  );
}
