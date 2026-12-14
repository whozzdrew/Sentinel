import type { SecurityFinding } from '@sentinel/types';
import {
  Activity,
  AlertTriangle,
  Bot,
  Building2,
  FileText,
  FolderGit2,
  GitPullRequest,
  LayoutDashboard,
  Moon,
  Plug,
  Settings,
  Shield,
  ShieldAlert,
  Sun,
} from 'lucide-react';
import { useEffect, useState } from 'react';
import { AssistantDrawer } from './components/AssistantDrawer';
import { FindingDrawer } from './components/FindingDrawer';
import { apiFetch, setStoredToken } from './lib/api';
import { FindingsPage } from './pages/FindingsPage';
import { IntegrationsPage } from './pages/IntegrationsPage';
import { OrganizationPage } from './pages/OrganizationPage';
import { OverviewPage } from './pages/OverviewPage';
import { ReportsPage } from './pages/ReportsPage';
import { RepositoriesPage } from './pages/RepositoriesPage';
import { ReviewsPage } from './pages/ReviewsPage';
import { ScansPage } from './pages/ScansPage';
import { SettingsPage } from './pages/SettingsPage';

type NavKey =
  | 'overview'
  | 'repositories'
  | 'reviews'
  | 'scans'
  | 'findings'
  | 'vulnerabilities'
  | 'reports'
  | 'integrations'
  | 'organization'
  | 'settings';

const NAV_ITEMS: Array<{ key: NavKey; label: string; icon: typeof LayoutDashboard }> = [
  { key: 'overview', label: 'Overview', icon: LayoutDashboard },
  { key: 'repositories', label: 'Repositories', icon: FolderGit2 },
  { key: 'reviews', label: 'Reviews', icon: GitPullRequest },
  { key: 'scans', label: 'Security Scans', icon: Activity },
  { key: 'findings', label: 'Findings', icon: AlertTriangle },
  { key: 'vulnerabilities', label: 'Vulnerabilities', icon: ShieldAlert },
  { key: 'reports', label: 'Reports', icon: FileText },
  { key: 'integrations', label: 'Integrations', icon: Plug },
  { key: 'organization', label: 'Organization', icon: Building2 },
  { key: 'settings', label: 'Settings', icon: Settings },
];

interface SessionState {
  user: { id: string; email: string; name: string };
  organization: { id: string; name: string; plan: string };
  role: string;
}

export function App() {
  const [session, setSession] = useState<SessionState | null>(null);
  const [checking, setChecking] = useState(true);
  const [authMode, setAuthMode] = useState<'login' | 'register'>('register');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [name, setName] = useState('');
  const [orgName, setOrgName] = useState('');
  const [authError, setAuthError] = useState<string | null>(null);

  const [nav, setNav] = useState<NavKey>('overview');
  const [theme, setTheme] = useState<'light' | 'dark'>(() =>
    (localStorage.getItem('sentinel_theme') as 'light' | 'dark') || 'light'
  );
  const [selectedFinding, setSelectedFinding] = useState<SecurityFinding | null>(null);
  const [assistantOpen, setAssistantOpen] = useState(false);
  const [assistantFinding, setAssistantFinding] = useState<SecurityFinding | undefined>(undefined);
  const [refreshKey, setRefreshKey] = useState(0);

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem('sentinel_theme', theme);
  }, [theme]);

  useEffect(() => {
    apiFetch<SessionState>('/api/v1/auth/me')
      .then(setSession)
      .catch(() => setSession(null))
      .finally(() => setChecking(false));
  }, []);

  async function handleAuth(e: React.FormEvent) {
    e.preventDefault();
    setAuthError(null);
    try {
      const endpoint = authMode === 'register' ? '/api/v1/auth/register' : '/api/v1/auth/login';
      const body =
        authMode === 'register'
          ? { email, password, name, organizationName: orgName || undefined }
          : { email, password };
      const res = await apiFetch<SessionState & { token: string }>(endpoint, {
        method: 'POST',
        body: JSON.stringify(body),
      });
      setStoredToken(res.token);
      setSession({ user: res.user, organization: res.organization, role: res.role });
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : 'Authentication failed');
    }
  }

  async function handleLogout() {
    await apiFetch('/api/v1/auth/logout', { method: 'POST' }).catch(() => {});
    setStoredToken(null);
    setSession(null);
  }

  if (checking) {
    return (
      <div className="auth-page">
        <div style={{ color: 'var(--text-muted)' }}>Loading Sentinel...</div>
      </div>
    );
  }

  if (!session) {
    return (
      <div className="auth-page">
        <div className="auth-card stack-md">
          <div className="row-gap">
            <span className="brand-mark">
              <Shield size={14} />
            </span>
            <div>
              <div style={{ fontWeight: 700, fontSize: 16 }}>Sentinel</div>
              <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                AI Security Engineering Platform
              </div>
            </div>
          </div>

          <div className="s-tabs">
            <button
              className={`s-tab ${authMode === 'register' ? 'active' : ''}`}
              onClick={() => setAuthMode('register')}
            >
              Create Workspace
            </button>
            <button
              className={`s-tab ${authMode === 'login' ? 'active' : ''}`}
              onClick={() => setAuthMode('login')}
            >
              Sign In
            </button>
          </div>

          {authError && (
            <div style={{ color: 'var(--sev-critical)', fontSize: 12.5 }}>{authError}</div>
          )}

          <form className="stack-sm" onSubmit={handleAuth}>
            {authMode === 'register' && (
              <>
                <div className="s-field">
                  <label className="s-label">Full Name</label>
                  <input
                    className="s-input"
                    required
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    placeholder="Alex Rivera"
                  />
                </div>
                <div className="s-field">
                  <label className="s-label">Organization Name</label>
                  <input
                    className="s-input"
                    value={orgName}
                    onChange={(e) => setOrgName(e.target.value)}
                    placeholder="Acme Engineering"
                  />
                </div>
              </>
            )}
            <div className="s-field">
              <label className="s-label">Work Email</label>
              <input
                type="email"
                className="s-input"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="alex@company.com"
              />
            </div>
            <div className="s-field">
              <label className="s-label">Password</label>
              <input
                type="password"
                className="s-input"
                required
                minLength={8}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Minimum 8 characters"
              />
            </div>
            <button type="submit" className="s-btn s-btn-primary s-btn-lg" style={{ marginTop: 6 }}>
              {authMode === 'register' ? 'Create Sentinel Workspace' : 'Sign In'}
            </button>
          </form>
        </div>
      </div>
    );
  }

  const currentNav = NAV_ITEMS.find((n) => n.key === nav)!;

  return (
    <div className="app-shell">
      <aside className="app-sidebar">
        <div className="sidebar-brand">
          <span className="brand-mark">
            <Shield size={14} />
          </span>
          <span>Sentinel</span>
        </div>

        <nav className="sidebar-nav" aria-label="Primary Navigation">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.key}
                className={`nav-item ${nav === item.key ? 'active' : ''}`}
                onClick={() => setNav(item.key)}
              >
                <Icon />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="sidebar-footer">
          <div style={{ fontWeight: 600, color: 'var(--text-primary)' }}>
            {session.organization.name}
          </div>
          <div style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
            {session.user.email} · {session.role}
          </div>
        </div>
      </aside>

      <div className="app-main">
        <header className="app-topbar">
          <h1 className="topbar-title">{currentNav.label}</h1>
          <div className="topbar-actions">
            <button
              className="s-btn s-btn-sm"
              onClick={() => {
                setAssistantFinding(undefined);
                setAssistantOpen(true);
              }}
            >
              <Bot size={14} /> AI Assistant
            </button>
            <button
              className="s-btn s-btn-ghost s-btn-sm"
              onClick={() => setTheme(theme === 'light' ? 'dark' : 'light')}
              aria-label="Toggle theme"
            >
              {theme === 'light' ? <Moon size={15} /> : <Sun size={15} />}
            </button>
          </div>
        </header>

        <main className="app-content">
          {nav === 'overview' && <OverviewPage onNavigate={(p) => setNav(p as NavKey)} />}
          {nav === 'repositories' && <RepositoriesPage onScanStarted={() => setNav('scans')} />}
          {nav === 'reviews' && <ReviewsPage onSelectFinding={setSelectedFinding} />}
          {nav === 'scans' && <ScansPage />}
          {nav === 'findings' && (
            <FindingsPage
              mode="findings"
              onSelectFinding={setSelectedFinding}
              refreshKey={refreshKey}
            />
          )}
          {nav === 'vulnerabilities' && (
            <FindingsPage
              mode="vulnerabilities"
              onSelectFinding={setSelectedFinding}
              refreshKey={refreshKey}
            />
          )}
          {nav === 'reports' && <ReportsPage />}
          {nav === 'integrations' && <IntegrationsPage />}
          {nav === 'organization' && <OrganizationPage />}
          {nav === 'settings' && (
            <SettingsPage
              user={session.user}
              theme={theme}
              onToggleTheme={() => setTheme(theme === 'light' ? 'dark' : 'light')}
              onLogout={handleLogout}
            />
          )}
        </main>
      </div>

      {selectedFinding && (
        <FindingDrawer
          finding={selectedFinding}
          onClose={() => setSelectedFinding(null)}
          onUpdated={(updated) => {
            setSelectedFinding(updated);
            setRefreshKey((k) => k + 1);
          }}
          onAskAssistant={(f) => {
            setAssistantFinding(f);
            setAssistantOpen(true);
          }}
        />
      )}

      <AssistantDrawer
        open={assistantOpen}
        onClose={() => setAssistantOpen(false)}
        contextFinding={assistantFinding}
      />
    </div>
  );
}
