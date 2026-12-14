import type { SecurityFinding, SuggestedPatch } from '@sentinel/types';
import { Check, ShieldAlert, Sparkles, X } from 'lucide-react';
import { useState } from 'react';
import { apiFetch } from '../lib/api';
import { SeverityBadge } from './SeverityBadge';

interface FindingDrawerProps {
  finding: SecurityFinding;
  onClose: () => void;
  onUpdated: (updated: SecurityFinding) => void;
  onAskAssistant: (finding: SecurityFinding) => void;
}

export function FindingDrawer({
  finding,
  onClose,
  onUpdated,
  onAskAssistant,
}: FindingDrawerProps) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [dismissReason, setDismissReason] = useState('');
  const [showDismiss, setShowDismiss] = useState(false);
  const [patch, setPatch] = useState<SuggestedPatch | undefined>(finding.suggestedPatch);

  async function updateStatus(status: SecurityFinding['status'], reason?: string) {
    setBusy(true);
    setError(null);
    try {
      const res = await apiFetch<{ finding: SecurityFinding }>(`/api/v1/findings/${finding.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ status, dismissReason: reason }),
      });
      onUpdated(res.finding);
      setShowDismiss(false);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to update finding');
    } finally {
      setBusy(false);
    }
  }

  async function generateFix() {
    setBusy(true);
    setError(null);
    try {
      const res = await apiFetch<{ patch: SuggestedPatch }>(`/api/v1/findings/${finding.id}/fix`, {
        method: 'POST',
      });
      setPatch(res.patch);
      onUpdated({ ...finding, suggestedPatch: res.patch });
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Unable to generate patch');
    } finally {
      setBusy(false);
    }
  }

  async function applyPatch() {
    setBusy(true);
    setError(null);
    try {
      const res = await apiFetch<{ applied: boolean; patch: SuggestedPatch }>(
        `/api/v1/findings/${finding.id}/apply-patch`,
        { method: 'POST' }
      );
      setPatch(res.patch);
      onUpdated({ ...finding, status: 'fixed', suggestedPatch: res.patch });
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to apply patch');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="s-drawer-overlay" onClick={onClose}>
      <aside className="s-drawer" onClick={(e) => e.stopPropagation()}>
        <div className="s-panel-header">
          <div className="row-gap">
            <SeverityBadge severity={finding.severity} />
            <span className="s-badge">{finding.confidence}</span>
            {finding.cweId && <span className="s-badge mono">{finding.cweId}</span>}
            {finding.cveId && <span className="s-badge mono">{finding.cveId}</span>}
          </div>
          <button className="s-btn s-btn-ghost s-btn-sm" onClick={onClose} aria-label="Close">
            <X size={16} />
          </button>
        </div>

        <div style={{ flex: 1, overflowY: 'auto', padding: 18 }} className="stack-md">
          <div>
            <h2 style={{ margin: '0 0 6px', fontSize: 16, fontWeight: 600 }}>{finding.title}</h2>
            <div className="mono" style={{ fontSize: 12, color: 'var(--text-muted)' }}>
              {finding.location.filePath}:{finding.location.startLine}
              {finding.owaspCategory ? ` · ${finding.owaspCategory}` : ''}
            </div>
          </div>

          {error && (
            <div
              style={{
                padding: '9px 12px',
                borderRadius: 'var(--radius-md)',
                background: 'var(--sev-critical-bg)',
                border: '1px solid var(--sev-critical-border)',
                color: 'var(--sev-critical)',
                fontSize: 12.5,
              }}
            >
              {error}
            </div>
          )}

          {finding.location.snippet && (
            <div>
              <div className="s-label" style={{ marginBottom: 6 }}>
                Affected Code
              </div>
              <pre className="s-code-block">{finding.location.snippet}</pre>
            </div>
          )}

          <div>
            <div className="s-label" style={{ marginBottom: 4 }}>
              Technical Explanation
            </div>
            <p style={{ margin: 0, color: 'var(--text-primary)' }}>{finding.description}</p>
          </div>

          <div>
            <div className="s-label" style={{ marginBottom: 4 }}>
              Evidence
            </div>
            <pre className="s-code-block">{finding.evidence}</pre>
          </div>

          <div>
            <div className="s-label" style={{ marginBottom: 4 }}>
              Potential Impact
            </div>
            <p style={{ margin: 0, color: 'var(--text-secondary)' }}>{finding.impact}</p>
          </div>

          <div>
            <div className="s-label" style={{ marginBottom: 4 }}>
              Remediation Guidance
            </div>
            <p style={{ margin: 0, color: 'var(--text-primary)' }}>{finding.remediation}</p>
          </div>

          {/* Sentinel Fix Section */}
          <div className="s-panel">
            <div className="s-panel-header">
              <div className="row-gap">
                <ShieldAlert size={15} />
                <span className="s-panel-title">Sentinel Fix</span>
              </div>
              <button className="s-btn s-btn-sm s-btn-primary" onClick={generateFix} disabled={busy}>
                <Sparkles size={13} /> {patch ? 'Regenerate Patch' : 'Generate Fix'}
              </button>
            </div>
            <div className="s-panel-body stack-sm">
              {!patch ? (
                <p style={{ margin: 0, fontSize: 12.5, color: 'var(--text-secondary)' }}>
                  Generate a proposed remediation patch with a unified diff and automated re-scan
                  validation. Code is never modified without your explicit approval.
                </p>
              ) : (
                <>
                  <div className="row-between">
                    <span className={`s-badge ${patch.validated ? 's-badge-success' : 's-badge-medium'}`}>
                      {patch.validated ? 'Re-scan Validated' : 'Manual Verification Required'}
                    </span>
                    <span className="s-badge">{patch.status}</span>
                  </div>
                  <p style={{ margin: 0, fontSize: 12.5 }}>{patch.explanation}</p>
                  <pre className="s-code-block">{patch.unifiedDiff}</pre>
                  {patch.validationNotes && (
                    <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                      {patch.validationNotes}
                    </div>
                  )}
                  {patch.status !== 'applied' && (
                    <div className="row-gap" style={{ marginTop: 4 }}>
                      <button
                        className="s-btn s-btn-sm s-btn-primary"
                        onClick={applyPatch}
                        disabled={busy}
                      >
                        <Check size={13} /> Approve &amp; Apply Patch
                      </button>
                    </div>
                  )}
                </>
              )}
            </div>
          </div>

          {showDismiss && (
            <div className="s-panel">
              <div className="s-panel-body stack-sm">
                <label className="s-label">Reason for dismissal</label>
                <textarea
                  className="s-textarea"
                  value={dismissReason}
                  onChange={(e) => setDismissReason(e.target.value)}
                  placeholder="e.g., Mitigated by upstream WAF / false positive in test fixture"
                />
                <div className="row-gap">
                  <button
                    className="s-btn s-btn-sm s-btn-danger"
                    disabled={busy || !dismissReason.trim()}
                    onClick={() => updateStatus('dismissed', dismissReason.trim())}
                  >
                    Confirm Dismiss
                  </button>
                  <button
                    className="s-btn s-btn-sm"
                    onClick={() => setShowDismiss(false)}
                  >
                    Cancel
                  </button>
                </div>
              </div>
            </div>
          )}
        </div>

        <div
          className="s-panel-header"
          style={{ borderTop: '1px solid var(--border-subtle)', borderBottom: 'none' }}
        >
          <div className="row-gap">
            <button
              className="s-btn s-btn-sm"
              onClick={() => onAskAssistant(finding)}
            >
              Ask Sentinel AI
            </button>
          </div>
          <div className="row-gap">
            {finding.status !== 'resolved' && finding.status !== 'fixed' && (
              <button
                className="s-btn s-btn-sm s-btn-primary"
                disabled={busy}
                onClick={() => updateStatus('resolved')}
              >
                Mark Resolved
              </button>
            )}
            {finding.status !== 'dismissed' && (
              <button
                className="s-btn s-btn-sm"
                disabled={busy}
                onClick={() => setShowDismiss(true)}
              >
                Dismiss
              </button>
            )}
          </div>
        </div>
      </aside>
    </div>
  );
}
