import { LogOut, Moon, Sun } from 'lucide-react';

export function SettingsPage({
  user,
  theme,
  onToggleTheme,
  onLogout,
}: {
  user: { name: string; email: string };
  theme: 'light' | 'dark';
  onToggleTheme: () => void;
  onLogout: () => void;
}) {
  return (
    <div className="stack-md" style={{ maxWidth: 720 }}>
      <div>
        <h2 style={{ margin: 0, fontSize: 16 }}>Settings</h2>
        <p style={{ margin: '2px 0 0', color: 'var(--text-secondary)', fontSize: 13 }}>
          Account preferences, interface theme, and security defaults.
        </p>
      </div>

      <div className="s-panel s-panel-body stack-md">
        <div className="row-between">
          <div>
            <div style={{ fontWeight: 600 }}>Signed-in Account</div>
            <div style={{ fontSize: 12.5, color: 'var(--text-secondary)' }}>
              {user.name} · {user.email}
            </div>
          </div>
          <button className="s-btn s-btn-danger" onClick={onLogout}>
            <LogOut size={14} /> Sign Out
          </button>
        </div>

        <hr style={{ border: 'none', borderTop: '1px solid var(--border-subtle)', margin: 0 }} />

        <div className="row-between">
          <div>
            <div style={{ fontWeight: 600 }}>Appearance</div>
            <div style={{ fontSize: 12.5, color: 'var(--text-secondary)' }}>
              Light theme is Sentinel&apos;s primary workspace theme; switch to Dark theme anytime.
            </div>
          </div>
          <button className="s-btn" onClick={onToggleTheme}>
            {theme === 'light' ? <Moon size={14} /> : <Sun size={14} />}
            Switch to {theme === 'light' ? 'Dark' : 'Light'} Theme
          </button>
        </div>
      </div>
    </div>
  );
}
