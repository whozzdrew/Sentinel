import type { OverviewMetrics } from '@sentinel/types';
import { ArrowRight, FolderGit2, ShieldCheck } from 'lucide-react';
import { useEffect, useState } from 'react';
import { apiFetch } from '../lib/api';
import { SeverityBadge, VerdictBadge } from '../components/SeverityBadge';

export function OverviewPage({ onNavigate }: { onNavigate: (page: string) => void }) {
  const [data, setData] = useState<OverviewMetrics | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    apiFetch<OverviewMetrics>('/api/v1/overview')
      .then(setData)
      .catch((e) => setError(e instanceof Error ? e.message : 'Failed to load overview'));
  }, []);

  if (error) {
    return <div className="s-panel s-panel-body">{error}</div>;
  }
  if (!data) {
    return <div className="s-panel s-panel-body">Loading security overview...</div>;
  }

  const dist = data.severityDistribution;
  const distTotal = Math.max(1, dist.total);

  return (
    <div className="stack-md">
      {/* KPI Row — 100% real data */}
      <div className="s-kpi-grid">
        <div className="s-kpi-card">
          <div className="s-kpi-label">Security Posture</div>
          <div className="s-kpi-value">
            {data.securityPostureScore === null ? '—' : `${data.securityPostureScore}/100`}
          </div>
          <div className="s-kpi-sub">
            {data.securityPostureScore === null
              ? 'Run a scan to compute posture'
              : 'Based on open findings'}
          </div>
        </div>
        <div className="s-kpi-card">
          <div className="s-kpi-label">Connected Repositories</div>
          <div className="s-kpi-value">{data.connectedRepositories}</div>
          <div className="s-kpi-sub">{data.activeProjects} active project(s)</div>
        </div>
        <div className="s-kpi-card">
          <div className="s-kpi-label">Open Findings</div>
          <div className="s-kpi-value">{data.openFindings}</div>
          <div className="s-kpi-sub">{data.totalFindings} total recorded</div>
        </div>
        <div className="s-kpi-card">
          <div className="s-kpi-label">Critical Vulnerabilities</div>
          <div
            className="s-kpi-value"
            style={{ color: data.criticalVulnerabilities > 0 ? 'var(--sev-critical)' : undefined }}
          >
            {data.criticalVulnerabilities}
          </div>
          <div className="s-kpi-sub">Immediate remediation required</div>
        </div>
        <div className="s-kpi-card">
          <div className="s-kpi-label">High Severity</div>
          <div
            className="s-kpi-value"
            style={{ color: data.highVulnerabilities > 0 ? 'var(--sev-high)' : undefined }}
          >
            {data.highVulnerabilities}
          </div>
          <div className="s-kpi-sub">Prioritize in current sprint</div>
        </div>
      </div>

      {/* Risk Distribution & Recommended Actions */}
      <div className="grid-2">
        <div className="s-panel">
          <div className="s-panel-header">
            <h2 className="s-panel-title">Risk Distribution</h2>
            <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>{dist.total} open</span>
          </div>
          <div className="s-panel-body stack-md">
            <div className="sev-bar">
              <div
                className="sev-bar-seg"
                style={{ width: `${(dist.critical / distTotal) * 100}%`, background: 'var(--sev-critical)' }}
              />
              <div
                className="sev-bar-seg"
                style={{ width: `${(dist.high / distTotal) * 100}%`, background: 'var(--sev-high)' }}
              />
              <div
                className="sev-bar-seg"
                style={{ width: `${(dist.medium / distTotal) * 100}%`, background: 'var(--sev-medium)' }}
              />
              <div
                className="sev-bar-seg"
                style={{ width: `${(dist.low / distTotal) * 100}%`, background: 'var(--sev-low)' }}
              />
            </div>
            <div className="row-between" style={{ fontSize: 12.5 }}>
              <span>Critical: <strong>{dist.critical}</strong></span>
              <span>High: <strong>{dist.high}</strong></span>
              <span>Medium: <strong>{dist.medium}</strong></span>
              <span>Low: <strong>{dist.low}</strong></span>
              <span>Info: <strong>{dist.info}</strong></span>
            </div>
            {data.vulnerabilityTrend.length > 0 && (
              <div style={{ marginTop: 4 }}>
                <div className="s-label" style={{ marginBottom: 6 }}>
                  Recorded Activity by Date
                </div>
                <div className="stack-sm">
                  {data.vulnerabilityTrend.slice(-5).map((pt) => (
                    <div key={pt.date} className="row-between mono" style={{ fontSize: 12 }}>
                      <span style={{ color: 'var(--text-secondary)' }}>{pt.date}</span>
                      <span>
                        C:{pt.critical} H:{pt.high} M:{pt.medium} L:{pt.low}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>

        <div className="s-panel">
          <div className="s-panel-header">
            <h2 className="s-panel-title">Recommended Actions</h2>
          </div>
          <div className="s-panel-body stack-sm">
            {data.recommendedActions.length === 0 ? (
              <div className="s-empty" style={{ padding: '20px 12px' }}>
                <ShieldCheck size={22} />
                <div className="s-empty-title">No urgent actions queued</div>
                <div className="s-empty-desc">
                  All connected repositories are scanned and no critical issues remain open.
                </div>
              </div>
            ) : (
              data.recommendedActions.map((act) => (
                <div
                  key={act.id}
                  className="row-between"
                  style={{
                    padding: '10px 12px',
                    borderRadius: 'var(--radius-md)',
                    border: '1px solid var(--border-subtle)',
                    background: 'var(--bg-subtle)',
                  }}
                >
                  <div>
                    <div className="row-gap" style={{ marginBottom: 3 }}>
                      <SeverityBadge severity={act.priority} />
                      <strong style={{ fontSize: 13 }}>{act.title}</strong>
                    </div>
                    <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                      {act.description}
                    </div>
                  </div>
                  <button
                    className="s-btn s-btn-sm"
                    onClick={() =>
                      onNavigate(
                        act.actionType === 'connect_repo'
                          ? 'repositories'
                          : act.actionType === 'configure_ai'
                            ? 'integrations'
                            : 'findings'
                      )
                    }
                  >
                    Open <ArrowRight size={13} />
                  </button>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Recent Scans & Recent PR Reviews */}
      <div className="grid-2">
        <div className="s-panel">
          <div className="s-panel-header">
            <h2 className="s-panel-title">Recent Security Scans</h2>
            <button className="s-btn s-btn-ghost s-btn-sm" onClick={() => onNavigate('scans')}>
              View all
            </button>
          </div>
          {data.recentScans.length === 0 ? (
            <div className="s-empty">
              <FolderGit2 size={22} />
              <div className="s-empty-title">No scans executed yet</div>
              <div className="s-empty-desc">
                Connect a repository and trigger a full scan to analyze SAST, secrets, dependencies,
                and infrastructure configs.
              </div>
              <button className="s-btn s-btn-primary s-btn-sm" onClick={() => onNavigate('repositories')}>
                Connect Repository
              </button>
            </div>
          ) : (
            <div className="s-table-wrap">
              <table className="s-table">
                <thead>
                  <tr>
                    <th>Target</th>
                    <th>Status</th>
                    <th>Findings</th>
                    <th>Files</th>
                  </tr>
                </thead>
                <tbody>
                  {data.recentScans.map((s) => (
                    <tr key={s.id}>
                      <td className="mono" style={{ fontSize: 12 }}>
                        {s.repositoryName ?? s.targetUrl ?? s.targetPath ?? s.id}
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
                      <td>{s.summary.total}</td>
                      <td>{s.filesScanned}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="s-panel">
          <div className="s-panel-header">
            <h2 className="s-panel-title">Recent Pull Request Reviews</h2>
            <button className="s-btn s-btn-ghost s-btn-sm" onClick={() => onNavigate('reviews')}>
              View all
            </button>
          </div>
          {data.recentReviews.length === 0 ? (
            <div className="s-empty">
              <div className="s-empty-title">No pull request reviews yet</div>
              <div className="s-empty-desc">
                Analyze a pull request diff or configure GitHub webhooks for automated PR security
                reviews.
              </div>
              <button className="s-btn s-btn-primary s-btn-sm" onClick={() => onNavigate('reviews')}>
                Review Pull Request
              </button>
            </div>
          ) : (
            <div className="s-table-wrap">
              <table className="s-table">
                <thead>
                  <tr>
                    <th>Pull Request</th>
                    <th>Verdict</th>
                    <th>Risk</th>
                  </tr>
                </thead>
                <tbody>
                  {data.recentReviews.map((r) => (
                    <tr key={r.id}>
                      <td>
                        <div style={{ fontWeight: 500 }}>
                          #{r.prNumber} {r.title}
                        </div>
                        <div className="mono" style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                          {r.repositoryName}
                        </div>
                      </td>
                      <td>
                        <VerdictBadge verdict={r.verdict} />
                      </td>
                      <td className="mono">{r.riskScore}/100</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
