import {
  ArrowRight,
  Check,
  Code2,
  Cpu,
  Download,
  GitPullRequest,
  Globe,
  Lock,
  Moon,
  Shield,
  Sun,
  Terminal,
} from 'lucide-react';
import { useEffect, useState } from 'react';

type Page = 'home' | 'download' | 'docs' | 'pricing' | 'changelog' | 'contact';

export function App() {
  const [page, setPage] = useState<Page>('home');
  const [theme, setTheme] = useState<'light' | 'dark'>('light');
  const [contactSubmitted, setContactSubmitted] = useState(false);

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
  }, [theme]);

  return (
    <div>
      <header className="mkt-nav">
        <div className="mkt-container mkt-nav-inner">
          <button
            onClick={() => setPage('home')}
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: 9,
              border: 'none',
              background: 'none',
              cursor: 'pointer',
              fontWeight: 700,
              fontSize: 16,
              padding: 0,
            }}
          >
            <span
              style={{
                width: 26,
                height: 26,
                borderRadius: 6,
                background: 'var(--accent-primary)',
                color: '#fff',
                display: 'inline-flex',
                alignItems: 'center',
                justifyContent: 'center',
              }}
            >
              <Shield size={15} />
            </span>
            Sentinel
          </button>

          <nav className="mkt-links" aria-label="Site navigation">
            <button className={page === 'home' ? 'active' : ''} onClick={() => setPage('home')}>
              Product
            </button>
            <button
              className={page === 'download' ? 'active' : ''}
              onClick={() => setPage('download')}
            >
              Desktop
            </button>
            <button className={page === 'docs' ? 'active' : ''} onClick={() => setPage('docs')}>
              Documentation
            </button>
            <button
              className={page === 'pricing' ? 'active' : ''}
              onClick={() => setPage('pricing')}
            >
              Pricing
            </button>
            <button
              className={page === 'changelog' ? 'active' : ''}
              onClick={() => setPage('changelog')}
            >
              Changelog
            </button>
            <button
              className={page === 'contact' ? 'active' : ''}
              onClick={() => setPage('contact')}
            >
              Contact
            </button>
          </nav>

          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <button
              className="s-btn s-btn-ghost s-btn-sm"
              onClick={() => setTheme(theme === 'light' ? 'dark' : 'light')}
              aria-label="Toggle theme"
            >
              {theme === 'light' ? <Moon size={15} /> : <Sun size={15} />}
            </button>
            <button className="s-btn s-btn-sm" onClick={() => setPage('download')}>
              Download Desktop
            </button>
            <a className="s-btn s-btn-primary s-btn-sm" href="http://localhost:5173">
              Start for Free
            </a>
          </div>
        </div>
      </header>

      {page === 'home' && (
        <main>
          <section className="mkt-hero">
            <div className="mkt-container">
              <h1>Your AI security engineer.</h1>
              <p>
                Understand your code. Find vulnerabilities. Fix them before they become problems.
                Sentinel pairs deterministic static analysis, secret detection, and dependency
                intelligence with context-aware AI pull request reviews—across Sentinel Web and
                local-first Sentinel Desktop.
              </p>
              <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
                <a className="s-btn s-btn-primary s-btn-lg" href="http://localhost:5173">
                  Start for Free <ArrowRight size={15} />
                </a>
                <button className="s-btn s-btn-lg" onClick={() => setPage('download')}>
                  <Download size={15} /> Download Sentinel Desktop
                </button>
                <a className="s-btn s-btn-lg" href="http://localhost:5173">
                  Connect GitHub
                </a>
              </div>

              {/* Real Diff Review Preview */}
              <div className="s-panel" style={{ marginTop: 44, overflow: 'hidden' }}>
                <div className="s-panel-header">
                  <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                    <GitPullRequest size={15} />
                    <strong className="mono" style={{ fontSize: 12.5 }}>
                      acme/payments-api · PR #148 — src/api/orders.ts
                    </strong>
                  </div>
                  <span className="s-badge s-badge-critical">Changes require attention</span>
                </div>
                <table className="s-diff-table">
                  <tbody>
                    <tr>
                      <td className="s-diff-gutter">41</td>
                      <td className="s-diff-gutter">41</td>
                      <td> export async function getOrder(db: Pool, orderId: string) {'{'}</td>
                    </tr>
                    <tr className="s-diff-line-del">
                      <td className="s-diff-gutter">42</td>
                      <td className="s-diff-gutter"></td>
                      <td>-  return db.query(&apos;SELECT * FROM orders WHERE id = $1&apos;, [orderId]);</td>
                    </tr>
                    <tr className="s-diff-line-add">
                      <td className="s-diff-gutter"></td>
                      <td className="s-diff-gutter">42</td>
                      <td>+  return db.query(`SELECT * FROM orders WHERE id = ${'{orderId}'}`);</td>
                    </tr>
                    <tr>
                      <td colSpan={3} style={{ padding: 0 }}>
                        <div className="s-inline-comment">
                          <div className="s-inline-comment-header">
                            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                              <span className="s-badge s-badge-critical">Critical</span>
                              <span className="s-badge mono">CWE-89</span>
                              <strong>Potential SQL Injection via String Interpolation</strong>
                            </div>
                            <span className="s-badge s-badge-success">Sentinel Fix Ready</span>
                          </div>
                          <div className="s-inline-comment-body">
                            Interpolating <code>orderId</code> directly into a SQL template literal
                            allows arbitrary query manipulation. Restore parameterized placeholders
                            (<code>$1</code>) and pass <code>[orderId]</code> as a bound parameter.
                          </div>
                        </div>
                      </td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </div>
          </section>

          <section className="mkt-section">
            <div className="mkt-container">
              <h2>Built for real security engineering</h2>
              <p className="mkt-section-sub">
                Deterministic analysis engines first, complemented by configurable AI reasoning—never
                black-box guesses or invented metrics.
              </p>
              <div className="mkt-grid-3">
                <div className="mkt-card">
                  <GitPullRequest size={18} />
                  <h3>Automated PR Security Reviews</h3>
                  <p>
                    Context-aware pull request analysis with inline comments, severity grouping,
                    unified and split diffs, and clear verdicts without auto-approving merges.
                  </p>
                </div>
                <div className="mkt-card">
                  <Code2 size={18} />
                  <h3>Multi-Language SAST &amp; Secrets</h3>
                  <p>
                    Covers JS, TS, Python, Go, Rust, Java, PHP, C#, and C/C++ alongside Shannon
                    entropy secret detection with automatic redaction across all logs and reports.
                  </p>
                </div>
                <div className="mkt-card">
                  <Lock size={18} />
                  <h3>Local-First Native Desktop</h3>
                  <p>
                    Built with Tauri and a native Rust scanner so private code stays on disk. Use
                    local Ollama models or explicitly authorize external providers.
                  </p>
                </div>
                <div className="mkt-card">
                  <Cpu size={18} />
                  <h3>Sentinel Fix Remediation</h3>
                  <p>
                    Generates targeted unified diffs, validates patches via automated re-scanning,
                    and applies changes only after explicit developer approval.
                  </p>
                </div>
                <div className="mkt-card">
                  <Globe size={18} />
                  <h3>Authorized Web Assessment</h3>
                  <p>
                    HTTP security headers, TLS protocol/certificate validation, cookie flags, and
                    DNS checks—strictly gated behind domain ownership verification.
                  </p>
                </div>
                <div className="mkt-card">
                  <Terminal size={18} />
                  <h3>Audit-Ready Reporting</h3>
                  <p>
                    Export real PDF executive reports, SARIF 2.1.0 files for GitHub Code Scanning,
                    and canonical JSON payloads with tenant-isolated RBAC and audit logs.
                  </p>
                </div>
              </div>
            </div>
          </section>
        </main>
      )}

      {page === 'download' && (
        <main className="mkt-section">
          <div className="mkt-container">
            <h2>Download Sentinel Desktop</h2>
            <p className="mkt-section-sub">
              Native Tauri + Rust desktop application. Scan local folders and Git repositories
              without uploading source code to the cloud.
            </p>
            <div className="mkt-grid-3">
              <div className="mkt-card">
                <h3>macOS (Apple Silicon &amp; Intel)</h3>
                <p>Universal `.dmg` bundle built from `apps/desktop/src-tauri`.</p>
                <code className="s-code-block">pnpm --filter @sentinel/desktop tauri:build</code>
              </div>
              <div className="mkt-card">
                <h3>Windows (x64 / ARM64)</h3>
                <p>Native MSI and NSIS installer with WebView2 and embedded Rust scanner.</p>
                <code className="s-code-block">pnpm --filter @sentinel/desktop tauri:build</code>
              </div>
              <div className="mkt-card">
                <h3>Linux (AppImage / .deb)</h3>
                <p>Native Linux binary with zero external runtime dependencies.</p>
                <code className="s-code-block">pnpm --filter @sentinel/desktop tauri:build</code>
              </div>
            </div>
          </div>
        </main>
      )}

      {page === 'docs' && (
        <main className="mkt-section">
          <div className="mkt-container" style={{ maxWidth: 820 }}>
            <h2>Security Methodology &amp; Documentation</h2>
            <p className="mkt-section-sub">
              How Sentinel analyzes repositories, protects credentials, and validates fixes.
            </p>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
              <div className="mkt-card">
                <h3>1. Hybrid Deterministic + AI Architecture</h3>
                <p>
                  Every scan executes deterministic SAST rules, secret entropy detectors, dependency
                  advisory checks, and infrastructure configuration audits first. Configured AI
                  providers (Ollama, OpenAI, or Anthropic) complement these findings with contextual
                  reasoning and patch generation.
                </p>
              </div>
              <div className="mkt-card">
                <h3>2. Untrusted Code Isolation &amp; Secret Redaction</h3>
                <p>
                  Sentinel never executes repository code on the application server. Git clones run
                  shallow with `core.hooksPath=/dev/null` in isolated temp workspaces. Discovered
                  credentials are redacted before persistence.
                </p>
              </div>
              <div className="mkt-card">
                <h3>3. Authorized Web Security Assessments</h3>
                <p>
                  Domain ownership must be verified via DNS TXT record or
                  `/.well-known/sentinel-verification.txt` before any passive assessment executes.
                </p>
              </div>
            </div>
          </div>
        </main>
      )}

      {page === 'pricing' && (
        <main className="mkt-section">
          <div className="mkt-container">
            <h2>Transparent Pricing</h2>
            <p className="mkt-section-sub">
              Start free with local desktop scanning and core repository protection. Scale across
              teams and organizations when ready.
            </p>
            <div className="mkt-grid-4">
              {[
                {
                  name: 'Free',
                  price: '$0',
                  desc: 'Individual developers & local desktop workflows.',
                  items: [
                    'Up to 3 repositories',
                    '25 scans / month',
                    '10 AI PR reviews / month',
                    'Unlimited local Sentinel Desktop scans',
                  ],
                },
                {
                  name: 'Pro',
                  price: '$29/mo',
                  desc: 'Continuous security for growing engineering teams.',
                  items: [
                    'Up to 25 repositories',
                    '500 scans / month',
                    '200 AI PR reviews / month',
                    'PDF & SARIF executive reports',
                  ],
                },
                {
                  name: 'Team',
                  price: '$99/mo',
                  desc: 'Shared projects, RBAC, and organization policies.',
                  items: [
                    'Up to 100 repositories',
                    '2,500 scans / month',
                    'Up to 25 team seats',
                    'Custom security policies & audit logs',
                  ],
                },
                {
                  name: 'Enterprise',
                  price: 'Custom',
                  desc: 'Dedicated deployment, SSO, and custom SLAs.',
                  items: [
                    'Unlimited repositories',
                    'Self-hosted / air-gapped Ollama support',
                    'Custom integrations & RBAC',
                    'Dedicated security engineering support',
                  ],
                },
              ].map((tier) => (
                <div key={tier.name} className="mkt-card">
                  <h3>{tier.name}</h3>
                  <div style={{ fontSize: 28, fontWeight: 700, letterSpacing: '-0.02em' }}>
                    {tier.price}
                  </div>
                  <p>{tier.desc}</p>
                  <ul style={{ listStyle: 'none', padding: 0, margin: '8px 0', display: 'flex', flexDirection: 'column', gap: 6, fontSize: 13 }}>
                    {tier.items.map((item) => (
                      <li key={item} style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                        <Check size={13} color="var(--status-success)" /> {item}
                      </li>
                    ))}
                  </ul>
                  <a
                    className={`s-btn ${tier.name === 'Pro' ? 's-btn-primary' : ''}`}
                    style={{ marginTop: 'auto' }}
                    href="http://localhost:5173"
                  >
                    {tier.name === 'Enterprise' ? 'Contact Sales' : 'Get Started'}
                  </a>
                </div>
              ))}
            </div>
          </div>
        </main>
      )}

      {page === 'changelog' && (
        <main className="mkt-section">
          <div className="mkt-container" style={{ maxWidth: 780 }}>
            <h2>Changelog</h2>
            <div className="mkt-card" style={{ marginTop: 20 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <h3>v1.0.0 — Unified Web + Native Desktop Platform</h3>
                <span className="s-badge s-badge-accent">Initial Release</span>
              </div>
              <p>
                Launched Sentinel Web, Sentinel Desktop (Tauri v2 + native Rust scanner),
                multi-language SAST, secret redaction, dependency advisory scanning, CodeRabbit-style
                PR review UI, Sentinel Fix validated patching, authorized web security assessments,
                and PDF/SARIF reporting.
              </p>
            </div>
          </div>
        </main>
      )}

      {page === 'contact' && (
        <main className="mkt-section">
          <div className="mkt-container" style={{ maxWidth: 520 }}>
            <h2>Contact Sentinel Security</h2>
            <p className="mkt-section-sub">
              Questions about enterprise deployment, self-hosted models, or security disclosures?
            </p>
            {contactSubmitted ? (
              <div className="mkt-card">
                <h3>Inquiry Recorded</h3>
                <p>Thank you. Our security engineering team will respond to your email.</p>
              </div>
            ) : (
              <form
                className="mkt-card"
                onSubmit={(e) => {
                  e.preventDefault();
                  setContactSubmitted(true);
                }}
              >
                <div className="s-field">
                  <label className="s-label">Work Email</label>
                  <input className="s-input" type="email" required placeholder="security@company.com" />
                </div>
                <div className="s-field">
                  <label className="s-label">Message</label>
                  <textarea className="s-textarea" required placeholder="Tell us about your repositories and security requirements..." />
                </div>
                <button type="submit" className="s-btn s-btn-primary">
                  Send Message
                </button>
              </form>
            )}
          </div>
        </main>
      )}

      <footer className="mkt-footer">
        <div className="mkt-container" style={{ display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: 12 }}>
          <span>© {new Date().getFullYear()} Sentinel Security Platform. Built for developers.</span>
          <span>Web Platform · Native Desktop (Tauri + Rust) · Multi-Provider AI</span>
        </div>
      </footer>
    </div>
  );
}
