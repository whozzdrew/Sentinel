import type { PullRequestReview, SecurityFinding } from '@sentinel/types';
import { Check, Columns2, FileCode2, GitPullRequest, Plus, Rows3 } from 'lucide-react';
import { useEffect, useState } from 'react';
import { SeverityBadge, VerdictBadge } from '../components/SeverityBadge';
import { apiFetch } from '../lib/api';

const EXAMPLE_DIFF = `diff --git a/src/api/users.ts b/src/api/users.ts
index 8a12f01..4b91e2a 100644
--- a/src/api/users.ts
+++ b/src/api/users.ts
@@ -12,6 +12,12 @@ export async function fetchUserProfile(db: any, req: any, res: any) {
   const userId = req.params.id;
-  const user = await db.query('SELECT id, name FROM users WHERE id = $1', [userId]);
+  const user = await db.query(\`SELECT * FROM users WHERE id = \${userId}\`);
   return res.json(user);
 }
+
+export function renderBio(container: HTMLElement, bioHtml: string) {
+  container.innerHTML = bioHtml;
+}`;

export function ReviewsPage({
  onSelectFinding,
}: {
  onSelectFinding: (finding: SecurityFinding) => void;
}) {
  const [reviews, setReviews] = useState<PullRequestReview[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [selectedFile, setSelectedFile] = useState<string | null>(null);
  const [diffMode, setDiffMode] = useState<'unified' | 'split'>('unified');
  const [showNewModal, setShowNewModal] = useState(false);

  const [repoName, setRepoName] = useState('acme/core-api');
  const [prTitle, setPrTitle] = useState('Add user profile endpoint and bio renderer');
  const [sourceBranch, setSourceBranch] = useState('feat/user-profile');
  const [diffText, setDiffText] = useState(EXAMPLE_DIFF);
  const [submitting, setSubmitting] = useState(false);

  async function load() {
    const res = await apiFetch<{ reviews: PullRequestReview[] }>('/api/v1/reviews');
    setReviews(res.reviews);
    if (res.reviews.length > 0 && !selectedId) {
      setSelectedId(res.reviews[0].id);
      setSelectedFile(res.reviews[0].files[0]?.filePath ?? null);
    }
  }

  useEffect(() => {
    void load();
  }, []);

  const activeReview = reviews.find((r) => r.id === selectedId) ?? reviews[0] ?? null;
  const activeFile =
    activeReview?.files.find((f) => f.filePath === selectedFile) ?? activeReview?.files[0] ?? null;

  async function handleAnalyzePr(e: React.FormEvent) {
    e.preventDefault();
    setSubmitting(true);
    try {
      const res = await apiFetch<{ review: PullRequestReview }>('/api/v1/reviews', {
        method: 'POST',
        body: JSON.stringify({
          repositoryName: repoName,
          prNumber: reviews.length + 1,
          title: prTitle,
          sourceBranch,
          targetBranch: 'main',
          diffText,
        }),
      });
      setShowNewModal(false);
      await load();
      setSelectedId(res.review.id);
      setSelectedFile(res.review.files[0]?.filePath ?? null);
    } finally {
      setSubmitting(false);
    }
  }

  async function toggleResolveComment(reviewId: string, commentId: string, resolved: boolean) {
    await apiFetch(`/api/v1/reviews/${reviewId}/comments/${commentId}`, {
      method: 'PATCH',
      body: JSON.stringify({ resolved }),
    });
    await load();
  }

  return (
    <div className="stack-md">
      <div className="row-between">
        <div>
          <h2 style={{ margin: 0, fontSize: 16 }}>Pull Request Reviews</h2>
          <p style={{ margin: '2px 0 0', color: 'var(--text-secondary)', fontSize: 13 }}>
            Context-aware security code reviews with inline annotations, severity grouping, and
            proposed fixes.
          </p>
        </div>
        <button className="s-btn s-btn-primary" onClick={() => setShowNewModal(true)}>
          <Plus size={15} /> Analyze Pull Request Diff
        </button>
      </div>

      {!activeReview ? (
        <div className="s-panel s-empty">
          <GitPullRequest size={24} />
          <div className="s-empty-title">No pull request reviews yet</div>
          <div className="s-empty-desc">
            Submit a unified git diff or connect GitHub webhooks to receive structured security code
            reviews with inline comments.
          </div>
          <button className="s-btn s-btn-primary" onClick={() => setShowNewModal(true)}>
            Analyze Pull Request Diff
          </button>
        </div>
      ) : (
        <>
          {/* PR Selector & Header */}
          <div className="s-panel">
            <div className="s-panel-header">
              <div className="row-gap">
                <select
                  className="s-select"
                  style={{ width: 'auto', minWidth: 260 }}
                  value={activeReview.id}
                  onChange={(e) => {
                    const next = reviews.find((r) => r.id === e.target.value);
                    setSelectedId(e.target.value);
                    setSelectedFile(next?.files[0]?.filePath ?? null);
                  }}
                >
                  {reviews.map((r) => (
                    <option key={r.id} value={r.id}>
                      {r.repositoryName} #{r.prNumber} — {r.title}
                    </option>
                  ))}
                </select>
                <span className="mono" style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                  {activeReview.sourceBranch} → {activeReview.targetBranch}
                </span>
              </div>
              <div className="row-gap">
                <VerdictBadge verdict={activeReview.verdict} />
                <span className="s-badge mono">Risk {activeReview.riskScore}/100</span>
              </div>
            </div>
            <div className="s-panel-body stack-sm">
              <div style={{ fontWeight: 600, fontSize: 14 }}>Review Summary</div>
              <p style={{ margin: 0, color: 'var(--text-primary)' }}>
                {activeReview.executiveSummary}
              </p>
              <p style={{ margin: 0, fontSize: 12.5, color: 'var(--text-secondary)' }}>
                {activeReview.securityAssessment}
              </p>
            </div>
          </div>

          {/* CodeRabbit-inspired Split Workspace: File Tree + Findings on left, Diff + Inline Comments on right */}
          <div className="pr-layout">
            <div className="stack-md">
              <div className="s-panel">
                <div className="s-panel-header">
                  <span className="s-panel-title">
                    Files Changed ({activeReview.files.length})
                  </span>
                </div>
                <div style={{ padding: 6 }} className="stack-sm">
                  {activeReview.files.map((f) => {
                    const count = activeReview.inlineComments.filter(
                      (c) => c.filePath === f.filePath
                    ).length;
                    return (
                      <button
                        key={f.filePath}
                        className={`file-tree-item ${activeFile?.filePath === f.filePath ? 'active' : ''}`}
                        onClick={() => setSelectedFile(f.filePath)}
                      >
                        <span className="row-gap" style={{ minWidth: 0 }}>
                          <FileCode2 size={13} />
                          <span style={{ overflow: 'hidden', textOverflow: 'ellipsis' }}>
                            {f.filePath}
                          </span>
                        </span>
                        <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                          +{f.additions}/-{f.deletions}
                          {count > 0 ? ` · ${count}` : ''}
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>

              <div className="s-panel">
                <div className="s-panel-header">
                  <span className="s-panel-title">
                    Findings ({activeReview.findings.length})
                  </span>
                </div>
                <div className="s-panel-body stack-sm">
                  {activeReview.findings.length === 0 ? (
                    <div style={{ fontSize: 12.5, color: 'var(--text-muted)' }}>
                      No findings in this pull request.
                    </div>
                  ) : (
                    activeReview.findings.map((f) => (
                      <button
                        key={f.id}
                        className="s-panel"
                        style={{
                          padding: '9px 10px',
                          textAlign: 'left',
                          cursor: 'pointer',
                          background: 'var(--bg-subtle)',
                        }}
                        onClick={() => onSelectFinding(f)}
                      >
                        <div className="row-between" style={{ marginBottom: 4 }}>
                          <SeverityBadge severity={f.severity} />
                          <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                            L{f.location.startLine}
                          </span>
                        </div>
                        <div style={{ fontSize: 12.5, fontWeight: 500 }}>{f.title}</div>
                      </button>
                    ))
                  )}
                </div>
              </div>
            </div>

            {/* Diff & Inline Annotations Panel */}
            <div className="s-panel" style={{ overflow: 'hidden' }}>
              <div className="s-panel-header">
                <span className="mono" style={{ fontSize: 12.5, fontWeight: 600 }}>
                  {activeFile?.filePath ?? 'Diff'}
                </span>
                <div className="row-gap">
                  <button
                    className={`s-btn s-btn-sm ${diffMode === 'unified' ? 's-btn-primary' : ''}`}
                    onClick={() => setDiffMode('unified')}
                  >
                    <Rows3 size={13} /> Unified
                  </button>
                  <button
                    className={`s-btn s-btn-sm ${diffMode === 'split' ? 's-btn-primary' : ''}`}
                    onClick={() => setDiffMode('split')}
                  >
                    <Columns2 size={13} /> Split
                  </button>
                </div>
              </div>

              {activeFile && (
                <div style={{ overflowX: 'auto' }}>
                  {activeFile.hunks.map((hunk, hIdx) => (
                    <div key={hIdx}>
                      <div className="s-diff-hunk mono" style={{ padding: '4px 12px' }}>
                        {hunk.header}
                      </div>

                      {diffMode === 'unified' ? (
                        <table className="s-diff-table">
                          <tbody>
                            {hunk.lines.map((line, lIdx) => {
                              const lineComments = activeReview.inlineComments.filter(
                                (c) =>
                                  c.filePath === activeFile.filePath &&
                                  c.line === line.newLineNumber &&
                                  line.type === 'addition'
                              );
                              return (
                                <>
                                  <tr
                                    key={lIdx}
                                    className={
                                      line.type === 'addition'
                                        ? 's-diff-line-add'
                                        : line.type === 'deletion'
                                          ? 's-diff-line-del'
                                          : ''
                                    }
                                  >
                                    <td className="s-diff-gutter">{line.oldLineNumber ?? ''}</td>
                                    <td className="s-diff-gutter">{line.newLineNumber ?? ''}</td>
                                    <td>
                                      {line.type === 'addition'
                                        ? '+'
                                        : line.type === 'deletion'
                                          ? '-'
                                          : ' '}
                                      {line.content}
                                    </td>
                                  </tr>
                                  {lineComments.map((cmt) => (
                                    <tr key={cmt.id}>
                                      <td colSpan={3} style={{ padding: 0 }}>
                                        <div className="s-inline-comment">
                                          <div className="s-inline-comment-header">
                                            <div className="row-gap">
                                              <SeverityBadge severity={cmt.severity} />
                                              <strong style={{ fontSize: 12.5 }}>{cmt.title}</strong>
                                            </div>
                                            <button
                                              className="s-btn s-btn-sm"
                                              onClick={() =>
                                                toggleResolveComment(
                                                  activeReview.id,
                                                  cmt.id,
                                                  !cmt.resolved
                                                )
                                              }
                                            >
                                              <Check size={12} />{' '}
                                              {cmt.resolved ? 'Resolved' : 'Mark Resolved'}
                                            </button>
                                          </div>
                                          {!cmt.resolved && (
                                            <div className="s-inline-comment-body stack-sm">
                                              {cmt.body.split('\n\n').map((para, pIdx) => (
                                                <p key={pIdx} style={{ margin: 0 }}>
                                                  {para.split(/(\*\*[^*]+\*\*|`[^`]+`)/g).map((seg, sIdx) => {
                                                    if (seg.startsWith('**') && seg.endsWith('**')) {
                                                      return <strong key={sIdx}>{seg.slice(2, -2)}</strong>;
                                                    }
                                                    if (seg.startsWith('`') && seg.endsWith('`')) {
                                                      return <code key={sIdx}>{seg.slice(1, -1)}</code>;
                                                    }
                                                    return <span key={sIdx}>{seg}</span>;
                                                  })}
                                                </p>
                                              ))}
                                              {cmt.suggestedCode && (
                                                <div>
                                                  <div className="s-label" style={{ marginBottom: 4 }}>
                                                    Suggested Fix
                                                  </div>
                                                  <pre className="s-code-block">
                                                    {cmt.suggestedCode}
                                                  </pre>
                                                </div>
                                              )}
                                            </div>
                                          )}
                                        </div>
                                      </td>
                                    </tr>
                                  ))}
                                </>
                              );
                            })}
                          </tbody>
                        </table>
                      ) : (
                        <div className="sbs-grid">
                          {hunk.lines.map((line, lIdx) => (
                            <div key={lIdx} style={{ display: 'contents' }}>
                              <div
                                className={`sbs-cell ${line.type === 'deletion' ? 's-diff-line-del' : ''}`}
                              >
                                <span className="s-diff-gutter" style={{ padding: '0 8px' }}>
                                  {line.type !== 'addition' ? line.oldLineNumber ?? '' : ''}
                                </span>
                                <span style={{ padding: '0 8px', whiteSpace: 'pre' }}>
                                  {line.type !== 'addition' ? line.content : ''}
                                </span>
                              </div>
                              <div
                                className={`sbs-cell ${line.type === 'addition' ? 's-diff-line-add' : ''}`}
                              >
                                <span className="s-diff-gutter" style={{ padding: '0 8px' }}>
                                  {line.type !== 'deletion' ? line.newLineNumber ?? '' : ''}
                                </span>
                                <span style={{ padding: '0 8px', whiteSpace: 'pre' }}>
                                  {line.type !== 'deletion' ? line.content : ''}
                                </span>
                              </div>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </>
      )}

      {showNewModal && (
        <div className="s-overlay" onClick={() => setShowNewModal(false)}>
          <div className="s-modal" style={{ maxWidth: 680 }} onClick={(e) => e.stopPropagation()}>
            <div className="s-panel-header">
              <h3 className="s-panel-title">Analyze Pull Request Diff</h3>
            </div>
            <form className="s-panel-body stack-md" onSubmit={handleAnalyzePr}>
              <div className="grid-2">
                <div className="s-field">
                  <label className="s-label">Repository</label>
                  <input
                    className="s-input"
                    required
                    value={repoName}
                    onChange={(e) => setRepoName(e.target.value)}
                  />
                </div>
                <div className="s-field">
                  <label className="s-label">Source Branch</label>
                  <input
                    className="s-input mono"
                    required
                    value={sourceBranch}
                    onChange={(e) => setSourceBranch(e.target.value)}
                  />
                </div>
              </div>
              <div className="s-field">
                <label className="s-label">Pull Request Title</label>
                <input
                  className="s-input"
                  required
                  value={prTitle}
                  onChange={(e) => setPrTitle(e.target.value)}
                />
              </div>
              <div className="s-field">
                <label className="s-label">Unified Diff (`git diff`)</label>
                <textarea
                  className="s-textarea mono"
                  style={{ minHeight: 200, fontSize: 12 }}
                  required
                  value={diffText}
                  onChange={(e) => setDiffText(e.target.value)}
                />
              </div>
              <div className="row-gap" style={{ justifyContent: 'flex-end' }}>
                <button type="button" className="s-btn" onClick={() => setShowNewModal(false)}>
                  Cancel
                </button>
                <button type="submit" className="s-btn s-btn-primary" disabled={submitting}>
                  {submitting ? 'Analyzing...' : 'Run Security Review'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
