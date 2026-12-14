import type { SecurityScan, WebAssessmentTarget } from '@sentinel/types';
import { Globe, Play, RefreshCw, ShieldAlert, XCircle } from 'lucide-react';
import { useEffect, useState } from 'react';
import { apiFetch } from '../lib/api';

export function ScansPage() {
  const [tab, setTab] = useState<'code' | 'web'>('code');
  const [scans, setScans] = useState<SecurityScan[]>([]);
  const [selectedScan, setSelectedScan] = useState<SecurityScan | null>(null);
  const [targets, setTargets] = useState<WebAssessmentTarget[]>([]);
  const [baseUrl, setBaseUrl] = useState('');
  const [verificationMethod, setVerificationMethod] = useState<'dns_txt' | 'http_well_known'>('dns_txt');
  const [webMessage, setWebMessage] = useState<string | null>(null);

  async function loadScans() {
    const res = await apiFetch<{ scans: SecurityScan[] }>('/api/v1/scans');
    setScans(res.scans);
    if (selectedScan) {
      const updated = res.scans.find((s) => s.id === selectedScan.id);
      if (updated) setSelectedScan(updated);
    }
  }

  async function loadWebTargets() {
    const res = await apiFetch<{ targets: WebAssessmentTarget[] }>('/api/v1/web-targets');
    setTargets(res.targets);
  }

  useEffect(() => {
    void loadScans();
    void loadWebTargets();
    const timer = setInterval(() => void loadScans(), 4000);
    return () => clearInterval(timer);
  }, []);

  async function cancelScan(id: string) {
    await apiFetch(`/api/v1/scans/${id}/cancel`, { method: 'POST' });
    await loadScans();
  }

  async function addWebTarget(e: React.FormEvent) {
    e.preventDefault();
    setWebMessage(null);
    try {
      await apiFetch('/api/v1/web-targets', {
        method: 'POST',
        body: JSON.stringify({ baseUrl, verificationMethod }),
      });
      setBaseUrl('');
      await loadWebTargets();
    } catch (err) {
      setWebMessage(err instanceof Error ? err.message : 'Failed to register target');
    }
  }

  async function verifyTarget(id: string) {
    const res = await apiFetch<{ verified: boolean; reason: string }>(
      `/api/v1/web-targets/${id}/verify`,
      { method: 'POST' }
    );
    setWebMessage(res.reason);
    await loadWebTargets();
  }

  async function runWebAssessment(id: string) {
    setWebMessage(null);
    try {
      const res = await apiFetch<{ scanId: string; result: { findings: unknown[] } }>(
        `/api/v1/web-targets/${id}/assess`,
        { method: 'POST' }
      );
      setWebMessage(
        `Assessment complete (Scan ${res.scanId}): ${res.result.findings.length} finding(s) recorded.`
      );
      await loadScans();
      await loadWebTargets();
    } catch (err) {
      setWebMessage(err instanceof Error ? err.message : 'Web assessment blocked');
    }
  }

  return (
    <div className="stack-md">
      <div className="row-between">
        <div>
          <h2 style={{ margin: 0, fontSize: 16 }}>Security Scans</h2>
          <p style={{ margin: '2px 0 0', color: 'var(--text-secondary)', fontSize: 13 }}>
            Track SAST, secret, dependency, configuration scans, and authorized web application
            assessments.
          </p>
        </div>
        <button className="s-btn" onClick={() => void loadScans()}>
          <RefreshCw size={14} /> Refresh
        </button>
      </div>

      <div className="s-tabs">
        <button className={`s-tab ${tab === 'code' ? 'active' : ''}`} onClick={() => setTab('code')}>
          Repository &amp; Code Scans ({scans.length})
        </button>
        <button className={`s-tab ${tab === 'web' ? 'active' : ''}`} onClick={() => setTab('web')}>
          Authorized Web Assessment ({targets.length})
        </button>
      </div>

      {tab === 'code' ? (
        <div className="grid-2" style={{ alignItems: 'start' }}>
          <div className="s-panel">
            <div className="s-panel-header">
              <span className="s-panel-title">Scan History</span>
            </div>
            {scans.length === 0 ? (
              <div className="s-empty">
                <div className="s-empty-title">No scans recorded yet</div>
                <div className="s-empty-desc">
                  Start a scan from the Repositories page to inspect progress and diagnostics here.
                </div>
              </div>
            ) : (
              <div className="s-table-wrap">
                <table className="s-table">
                  <thead>
                    <tr>
                      <th>Target</th>
                      <th>Status</th>
                      <th>Progress</th>
                      <th>Findings</th>
                      <th></th>
                    </tr>
                  </thead>
                  <tbody>
                    {scans.map((s) => (
                      <tr
                        key={s.id}
                        style={{ cursor: 'pointer' }}
                        onClick={() => setSelectedScan(s)}
                      >
                        <td>
                          <div className="mono" style={{ fontSize: 12, fontWeight: 500 }}>
                            {s.repositoryName ?? s.targetUrl ?? s.id}
                          </div>
                          <div style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                            {s.type} · {new Date(s.startedAt).toLocaleString()}
                          </div>
                        </td>
                        <td>
                          <span
                            className={`s-badge ${
                              s.status === 'completed'
                                ? 's-badge-success'
                                : s.status === 'failed'
                                  ? 's-badge-critical'
                                  : 's-badge-accent'
                            }`}
                          >
                            {s.status}
                          </span>
                        </td>
                        <td className="mono">{s.progress}%</td>
                        <td className="mono">{s.summary.total}</td>
                        <td>
                          {s.status === 'running' && (
                            <button
                              className="s-btn s-btn-sm s-btn-danger"
                              onClick={(e) => {
                                e.stopPropagation();
                                void cancelScan(s.id);
                              }}
                            >
                              <XCircle size={12} /> Cancel
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          <div className="s-panel">
            <div className="s-panel-header">
              <span className="s-panel-title">Scan Diagnostics &amp; Logs</span>
            </div>
            <div className="s-panel-body">
              {!selectedScan ? (
                <div style={{ color: 'var(--text-muted)', fontSize: 13 }}>
                  Select a scan from the table to inspect execution logs, file count, and summary.
                </div>
              ) : (
                <div className="stack-sm">
                  <div className="row-between">
                    <strong className="mono" style={{ fontSize: 12.5 }}>
                      {selectedScan.id}
                    </strong>
                    <span className="s-badge">{selectedScan.filesScanned} files scanned</span>
                  </div>
                  {selectedScan.error && (
                    <div style={{ color: 'var(--sev-critical)', fontSize: 12.5 }}>
                      Error: {selectedScan.error}
                    </div>
                  )}
                  <pre className="s-code-block" style={{ maxHeight: 360 }}>
                    {selectedScan.logs.length === 0
                      ? 'Waiting for worker logs...'
                      : selectedScan.logs
                          .map((l) => `[${l.timestamp.slice(11, 19)}] [${l.stage}] ${l.message}`)
                          .join('\n')}
                  </pre>
                </div>
              )}
            </div>
          </div>
        </div>
      ) : (
        <div className="stack-md">
          <div className="s-panel">
            <div className="s-panel-header">
              <div className="row-gap">
                <Globe size={15} />
                <span className="s-panel-title">Register Authorized Web Target</span>
              </div>
              <span className="s-badge">Ownership Verification Required</span>
            </div>
            <form className="s-panel-body row-gap" onSubmit={addWebTarget}>
              <input
                className="s-input mono"
                style={{ flex: 1, minWidth: 260 }}
                required
                value={baseUrl}
                onChange={(e) => setBaseUrl(e.target.value)}
                placeholder="https://app.yourdomain.com"
              />
              <select
                className="s-select"
                style={{ width: 200 }}
                value={verificationMethod}
                onChange={(e) =>
                  setVerificationMethod(e.target.value as 'dns_txt' | 'http_well_known')
                }
              >
                <option value="dns_txt">DNS TXT Record</option>
                <option value="http_well_known">HTTP /.well-known</option>
              </select>
              <button type="submit" className="s-btn s-btn-primary">
                Register Target
              </button>
            </form>
            {webMessage && (
              <div
                style={{
                  padding: '0 16px 14px',
                  fontSize: 12.5,
                  color: 'var(--accent-text)',
                }}
              >
                {webMessage}
              </div>
            )}
          </div>

          <div className="s-panel">
            <div className="s-table-wrap">
              <table className="s-table">
                <thead>
                  <tr>
                    <th>Domain / URL</th>
                    <th>Verification Token</th>
                    <th>Status</th>
                    <th style={{ textAlign: 'right' }}>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {targets.length === 0 ? (
                    <tr>
                      <td colSpan={4} style={{ textAlign: 'center', color: 'var(--text-muted)' }}>
                        No domains registered. Sentinel enforces ownership verification before
                        assessing any web target.
                      </td>
                    </tr>
                  ) : (
                    targets.map((t) => (
                      <tr key={t.id}>
                        <td>
                          <div className="mono" style={{ fontWeight: 600 }}>
                            {t.domain}
                          </div>
                          <div style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                            {t.baseUrl} · {t.verificationMethod}
                          </div>
                        </td>
                        <td className="mono" style={{ fontSize: 11.5 }}>
                          {t.verificationToken}
                        </td>
                        <td>
                          <span className={`s-badge ${t.verified ? 's-badge-success' : 's-badge-medium'}`}>
                            {t.verified ? 'Verified' : 'Unverified'}
                          </span>
                        </td>
                        <td style={{ textAlign: 'right' }}>
                          <div className="row-gap" style={{ justifyContent: 'flex-end' }}>
                            {!t.verified && (
                              <button
                                className="s-btn s-btn-sm"
                                onClick={() => void verifyTarget(t.id)}
                              >
                                <ShieldAlert size={12} /> Verify Ownership
                              </button>
                            )}
                            <button
                              className="s-btn s-btn-sm s-btn-primary"
                              disabled={!t.verified}
                              onClick={() => void runWebAssessment(t.id)}
                            >
                              <Play size={12} /> Run Passive Assessment
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
