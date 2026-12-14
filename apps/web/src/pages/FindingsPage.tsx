import type { SecurityFinding } from '@sentinel/types';
import { Search } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { SeverityBadge } from '../components/SeverityBadge';
import { apiFetch } from '../lib/api';

export function FindingsPage({
  mode,
  onSelectFinding,
  refreshKey,
}: {
  mode: 'findings' | 'vulnerabilities';
  onSelectFinding: (finding: SecurityFinding) => void;
  refreshKey: number;
}) {
  const [findings, setFindings] = useState<SecurityFinding[]>([]);
  const [severity, setSeverity] = useState('');
  const [category, setCategory] = useState(mode === 'vulnerabilities' ? 'dependency' : '');
  const [status, setStatus] = useState('');
  const [query, setQuery] = useState('');

  useEffect(() => {
    const qs = new URLSearchParams();
    if (severity) qs.set('severity', severity);
    if (category) qs.set('category', category);
    if (status) qs.set('status', status);
    apiFetch<{ findings: SecurityFinding[] }>(`/api/v1/findings?${qs.toString()}`).then((res) =>
      setFindings(res.findings)
    );
  }, [severity, category, status, refreshKey]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return findings;
    return findings.filter(
      (f) =>
        f.title.toLowerCase().includes(q) ||
        f.location.filePath.toLowerCase().includes(q) ||
        (f.cweId ?? '').toLowerCase().includes(q) ||
        (f.cveId ?? '').toLowerCase().includes(q)
    );
  }, [findings, query]);

  return (
    <div className="stack-md">
      <div className="row-between">
        <div>
          <h2 style={{ margin: 0, fontSize: 16 }}>
            {mode === 'vulnerabilities' ? 'Vulnerabilities & Advisories' : 'Security Findings'}
          </h2>
          <p style={{ margin: '2px 0 0', color: 'var(--text-secondary)', fontSize: 13 }}>
            {mode === 'vulnerabilities'
              ? 'Tracked CVEs, vulnerable packages, and OWASP-classified security issues.'
              : 'All deterministic and AI-correlated findings across SAST, secrets, dependencies, and configs.'}
          </p>
        </div>
        <span className="s-badge">{filtered.length} shown</span>
      </div>

      <div className="s-panel s-panel-body row-gap">
        <div style={{ position: 'relative', flex: 1, minWidth: 220 }}>
          <Search
            size={14}
            style={{
              position: 'absolute',
              left: 10,
              top: '50%',
              transform: 'translateY(-50%)',
              color: 'var(--text-muted)',
            }}
          />
          <input
            className="s-input"
            style={{ paddingLeft: 30 }}
            placeholder="Filter by title, file path, CWE, or CVE..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>
        <select
          className="s-select"
          style={{ width: 150 }}
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
        >
          <option value="">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
          <option value="info">Info</option>
        </select>
        <select
          className="s-select"
          style={{ width: 160 }}
          value={category}
          onChange={(e) => setCategory(e.target.value)}
        >
          <option value="">All Categories</option>
          <option value="sast">SAST</option>
          <option value="secret">Secrets</option>
          <option value="dependency">Dependencies</option>
          <option value="config">Configuration</option>
          <option value="web">Web Assessment</option>
        </select>
        <select
          className="s-select"
          style={{ width: 145 }}
          value={status}
          onChange={(e) => setStatus(e.target.value)}
        >
          <option value="">All Statuses</option>
          <option value="open">Open</option>
          <option value="fixed">Fixed</option>
          <option value="resolved">Resolved</option>
          <option value="dismissed">Dismissed</option>
        </select>
      </div>

      <div className="s-panel">
        {filtered.length === 0 ? (
          <div className="s-empty">
            <div className="s-empty-title">No matching findings</div>
            <div className="s-empty-desc">
              Adjust your filters or run a security scan on a repository to inspect findings.
            </div>
          </div>
        ) : (
          <div className="s-table-wrap">
            <table className="s-table">
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Finding</th>
                  <th>Category</th>
                  <th>Location</th>
                  <th>CWE / CVE</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((f) => (
                  <tr key={f.id} style={{ cursor: 'pointer' }} onClick={() => onSelectFinding(f)}>
                    <td>
                      <SeverityBadge severity={f.severity} />
                    </td>
                    <td>
                      <div style={{ fontWeight: 500 }}>{f.title}</div>
                      <div style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                        {f.ruleId} · {f.confidence} confidence
                      </div>
                    </td>
                    <td>
                      <span className="s-badge">{f.category}</span>
                    </td>
                    <td className="mono" style={{ fontSize: 12 }}>
                      {f.location.filePath}:{f.location.startLine}
                    </td>
                    <td className="mono" style={{ fontSize: 12 }}>
                      {f.cveId ?? f.cweId ?? '—'}
                    </td>
                    <td>
                      <span
                        className={`s-badge ${
                          f.status === 'fixed' || f.status === 'resolved'
                            ? 's-badge-success'
                            : f.status === 'dismissed'
                              ? ''
                              : 's-badge-accent'
                        }`}
                      >
                        {f.status}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
