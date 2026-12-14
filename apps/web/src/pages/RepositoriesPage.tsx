import type { Repository } from '@sentinel/types';
import { FolderGit2, Play, Plus, Trash2 } from 'lucide-react';
import { useEffect, useState } from 'react';
import { apiFetch } from '../lib/api';

export function RepositoriesPage({ onScanStarted }: { onScanStarted: () => void }) {
  const [repos, setRepos] = useState<Repository[]>([]);
  const [showModal, setShowModal] = useState(false);
  const [fullName, setFullName] = useState('');
  const [localPath, setLocalPath] = useState('');
  const [cloneUrl, setCloneUrl] = useState('');
  const [scanFrequency, setScanFrequency] = useState<Repository['scanFrequency']>('manual');
  const [autoReviewEnabled, setAutoReviewEnabled] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  async function load() {
    const res = await apiFetch<{ repositories: Repository[] }>('/api/v1/repositories');
    setRepos(res.repositories);
  }

  useEffect(() => {
    void load();
  }, []);

  async function handleConnect(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await apiFetch('/api/v1/repositories', {
        method: 'POST',
        body: JSON.stringify({
          provider: cloneUrl ? 'github' : 'local',
          fullName: fullName.trim(),
          localPath: localPath.trim() || undefined,
          cloneUrl: cloneUrl.trim() || undefined,
          scanFrequency,
          autoReviewEnabled,
        }),
      });
      setShowModal(false);
      setFullName('');
      setLocalPath('');
      setCloneUrl('');
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to connect repository');
    }
  }

  async function triggerScan(repoId: string) {
    setBusyId(repoId);
    try {
      await apiFetch(`/api/v1/repositories/${repoId}/scan`, {
        method: 'POST',
        body: JSON.stringify({ type: 'full' }),
      });
      onScanStarted();
    } finally {
      setBusyId(null);
    }
  }

  async function toggleAutoReview(repo: Repository) {
    await apiFetch(`/api/v1/repositories/${repo.id}`, {
      method: 'PATCH',
      body: JSON.stringify({ autoReviewEnabled: !repo.autoReviewEnabled }),
    });
    await load();
  }

  async function removeRepo(repoId: string) {
    await apiFetch(`/api/v1/repositories/${repoId}`, { method: 'DELETE' });
    await load();
  }

  return (
    <div className="stack-md">
      <div className="row-between">
        <div>
          <h2 style={{ margin: 0, fontSize: 16 }}>Connected Repositories</h2>
          <p style={{ margin: '2px 0 0', color: 'var(--text-secondary)', fontSize: 13 }}>
            Monitor local codebases or Git repositories with automated SAST, secret detection,
            dependency analysis, and PR reviews.
          </p>
        </div>
        <button className="s-btn s-btn-primary" onClick={() => setShowModal(true)}>
          <Plus size={15} /> Connect Repository
        </button>
      </div>

      <div className="s-panel">
        {repos.length === 0 ? (
          <div className="s-empty">
            <FolderGit2 size={24} />
            <div className="s-empty-title">No repositories connected</div>
            <div className="s-empty-desc">
              Connect a local workspace path or a Git clone URL to start scanning real source code.
            </div>
            <button className="s-btn s-btn-primary" onClick={() => setShowModal(true)}>
              Connect Repository
            </button>
          </div>
        ) : (
          <div className="s-table-wrap">
            <table className="s-table">
              <thead>
                <tr>
                  <th>Repository</th>
                  <th>Source</th>
                  <th>Auto PR Review</th>
                  <th>Frequency</th>
                  <th>Last Scan</th>
                  <th style={{ textAlign: 'right' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {repos.map((r) => (
                  <tr key={r.id}>
                    <td>
                      <div style={{ fontWeight: 600 }}>{r.fullName}</div>
                      <div className="mono" style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                        {r.defaultBranch} · {r.localPath ?? r.cloneUrl}
                      </div>
                    </td>
                    <td>
                      <span className="s-badge">{r.provider}</span>
                    </td>
                    <td>
                      <button
                        className={`s-badge ${r.autoReviewEnabled ? 's-badge-success' : ''}`}
                        style={{ cursor: 'pointer' }}
                        onClick={() => toggleAutoReview(r)}
                      >
                        {r.autoReviewEnabled ? 'Enabled' : 'Disabled'}
                      </button>
                    </td>
                    <td>{r.scanFrequency}</td>
                    <td className="mono" style={{ fontSize: 12 }}>
                      {r.lastScanSummary
                        ? `${r.lastScanSummary.total} findings (${r.lastScanSummary.critical}C / ${r.lastScanSummary.high}H)`
                        : 'Never scanned'}
                    </td>
                    <td style={{ textAlign: 'right' }}>
                      <div className="row-gap" style={{ justifyContent: 'flex-end' }}>
                        <button
                          className="s-btn s-btn-sm s-btn-primary"
                          disabled={busyId === r.id}
                          onClick={() => triggerScan(r.id)}
                        >
                          <Play size={12} /> Scan Now
                        </button>
                        <button
                          className="s-btn s-btn-sm s-btn-ghost"
                          onClick={() => removeRepo(r.id)}
                          aria-label="Remove repository"
                        >
                          <Trash2 size={13} />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {showModal && (
        <div className="s-overlay" onClick={() => setShowModal(false)}>
          <div className="s-modal" onClick={(e) => e.stopPropagation()}>
            <div className="s-panel-header">
              <h3 className="s-panel-title">Connect Repository</h3>
            </div>
            <form className="s-panel-body stack-md" onSubmit={handleConnect}>
              {error && (
                <div style={{ color: 'var(--sev-critical)', fontSize: 12.5 }}>{error}</div>
              )}
              <div className="s-field">
                <label className="s-label">Repository Name (owner/repo)</label>
                <input
                  className="s-input"
                  required
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="acme/backend-api"
                />
              </div>
              <div className="s-field">
                <label className="s-label">Local Directory Path (for local filesystem scanning)</label>
                <input
                  className="s-input mono"
                  value={localPath}
                  onChange={(e) => setLocalPath(e.target.value)}
                  placeholder="/home/antigravity/whozzdrew/Sentinel"
                />
              </div>
              <div className="s-field">
                <label className="s-label">Or Git Clone URL (HTTPS)</label>
                <input
                  className="s-input mono"
                  value={cloneUrl}
                  onChange={(e) => setCloneUrl(e.target.value)}
                  placeholder="https://github.com/owner/repo.git"
                />
              </div>
              <div className="grid-2">
                <div className="s-field">
                  <label className="s-label">Scan Frequency</label>
                  <select
                    className="s-select"
                    value={scanFrequency}
                    onChange={(e) => setScanFrequency(e.target.value as Repository['scanFrequency'])}
                  >
                    <option value="manual">Manual</option>
                    <option value="on_push">On Push</option>
                    <option value="daily">Daily</option>
                    <option value="weekly">Weekly</option>
                  </select>
                </div>
                <div className="s-field" style={{ justifyContent: 'flex-end' }}>
                  <label className="row-gap" style={{ cursor: 'pointer', fontSize: 13 }}>
                    <input
                      type="checkbox"
                      checked={autoReviewEnabled}
                      onChange={(e) => setAutoReviewEnabled(e.target.checked)}
                    />
                    Enable automatic PR security reviews
                  </label>
                </div>
              </div>
              <div className="row-gap" style={{ justifyContent: 'flex-end' }}>
                <button type="button" className="s-btn" onClick={() => setShowModal(false)}>
                  Cancel
                </button>
                <button type="submit" className="s-btn s-btn-primary">
                  Connect
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
