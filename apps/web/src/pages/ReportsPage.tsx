import type { Repository } from '@sentinel/types';
import { Download, FileJson, FileText } from 'lucide-react';
import { useEffect, useState } from 'react';
import { apiFetch, downloadReport } from '../lib/api';

export function ReportsPage() {
  const [repos, setRepos] = useState<Repository[]>([]);
  const [selectedRepoId, setSelectedRepoId] = useState('');
  const [downloading, setDownloading] = useState<string | null>(null);

  useEffect(() => {
    apiFetch<{ repositories: Repository[] }>('/api/v1/repositories').then((r) =>
      setRepos(r.repositories)
    );
  }, []);

  async function handleExport(format: 'pdf' | 'json' | 'sarif') {
    setDownloading(format);
    try {
      await downloadReport(format, selectedRepoId || undefined);
    } finally {
      setDownloading(null);
    }
  }

  return (
    <div className="stack-md">
      <div>
        <h2 style={{ margin: 0, fontSize: 16 }}>Security Reports</h2>
        <p style={{ margin: '2px 0 0', color: 'var(--text-secondary)', fontSize: 13 }}>
          Generate executive PDF reports, structured JSON exports, or SARIF 2.1.0 files from real
          scan findings.
        </p>
      </div>

      <div className="s-panel s-panel-body stack-md">
        <div className="s-field" style={{ maxWidth: 380 }}>
          <label className="s-label">Report Scope</label>
          <select
            className="s-select"
            value={selectedRepoId}
            onChange={(e) => setSelectedRepoId(e.target.value)}
          >
            <option value="">Organization-wide (All Repositories)</option>
            {repos.map((r) => (
              <option key={r.id} value={r.id}>
                {r.fullName}
              </option>
            ))}
          </select>
        </div>

        <div className="grid-3">
          <div className="s-panel s-panel-body stack-sm">
            <div className="row-gap">
              <FileText size={16} />
              <strong>Executive PDF Report</strong>
            </div>
            <p style={{ margin: 0, fontSize: 12.5, color: 'var(--text-secondary)' }}>
              Formatted executive summary, severity breakdown, affected components, and remediation
              guidance for stakeholders and auditors.
            </p>
            <button
              className="s-btn s-btn-primary"
              disabled={downloading !== null}
              onClick={() => void handleExport('pdf')}
            >
              <Download size={14} /> {downloading === 'pdf' ? 'Generating PDF...' : 'Download PDF'}
            </button>
          </div>

          <div className="s-panel s-panel-body stack-sm">
            <div className="row-gap">
              <FileJson size={16} />
              <strong>SARIF 2.1.0 Export</strong>
            </div>
            <p style={{ margin: 0, fontSize: 12.5, color: 'var(--text-secondary)' }}>
              Industry-standard SARIF format compatible with GitHub Code Scanning, VS Code, and CI
              security gates.
            </p>
            <button
              className="s-btn"
              disabled={downloading !== null}
              onClick={() => void handleExport('sarif')}
            >
              <Download size={14} /> Download SARIF
            </button>
          </div>

          <div className="s-panel s-panel-body stack-sm">
            <div className="row-gap">
              <FileJson size={16} />
              <strong>Structured JSON Data</strong>
            </div>
            <p style={{ margin: 0, fontSize: 12.5, color: 'var(--text-secondary)' }}>
              Raw canonical Sentinel finding payloads for SIEM ingestion, data warehouses, and
              custom pipelines.
            </p>
            <button
              className="s-btn"
              disabled={downloading !== null}
              onClick={() => void handleExport('json')}
            >
              <Download size={14} /> Download JSON
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
