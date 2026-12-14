import { invoke } from '@tauri-apps/api/core';
import {
  Bot,
  Check,
  ExternalLink,
  FileCode2,
  FolderOpen,
  Lock,
  Moon,
  Play,
  Send,
  Shield,
  Sun,
  Terminal,
} from 'lucide-react';
import { useEffect, useState } from 'react';

interface LocalFinding {
  id: string;
  ruleId: string;
  title: string;
  severity: string;
  confidence: string;
  category: string;
  cweId?: string;
  filePath: string;
  startLine: number;
  evidence: string;
  description: string;
  remediation: string;
  suggestedLine?: string;
}

interface LocalScanResult {
  rootPath: string;
  filesScanned: number;
  findings: LocalFinding[];
  logs: string[];
}

function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

export function App() {
  const [theme, setTheme] = useState<'light' | 'dark'>('light');
  const [projectPath, setProjectPath] = useState('');
  const [recentProjects, setRecentProjects] = useState<string[]>(() => {
    try {
      return JSON.parse(localStorage.getItem('sentinel_desktop_recent') ?? '[]');
    } catch {
      return [];
    }
  });
  const [files, setFiles] = useState<string[]>([]);
  const [activeFile, setActiveFile] = useState<string | null>(null);
  const [fileContent, setFileContent] = useState<string>('');
  const [scanResult, setScanResult] = useState<LocalScanResult | null>(null);
  const [selectedFinding, setSelectedFinding] = useState<LocalFinding | null>(null);
  const [scanning, setScanning] = useState(false);
  const [workspaceTab, setWorkspaceTab] = useState<'findings' | 'code'>('findings');
  const [bottomTab, setBottomTab] = useState<'logs' | 'network'>('logs');
  const [logs, setLogs] = useState<string[]>([
    '[sentinel-desktop] Local Rust scanning engine initialized. Source code remains on disk.',
  ]);
  const [networkLog, setNetworkLog] = useState<string[]>([
    '[privacy] Cloud sync disabled. 0 bytes of source code uploaded.',
  ]);

  // Local AI Assistant state
  const [ollamaEndpoint, setOllamaEndpoint] = useState('http://localhost:11434');
  const [ollamaModel, setOllamaModel] = useState('qwen2.5-coder:14b');
  const [cloudAiConsent, setCloudAiConsent] = useState(false);
  const [chatInput, setChatInput] = useState('');
  const [chatHistory, setChatHistory] = useState<Array<{ role: 'user' | 'assistant'; text: string }>>([
    {
      role: 'assistant',
      text: 'Sentinel Desktop AI Assistant is running in local-first mode. Open a project folder and run a local scan to inspect vulnerabilities.',
    },
  ]);

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
  }, [theme]);

  function addLog(line: string) {
    setLogs((prev) => [...prev, line]);
  }

  async function openInBrowser(url: string, label: string) {
    setNetworkLog((prev) => [
      ...prev,
      `[${new Date().toLocaleTimeString()}] Opened system browser (${label}) → ${url}`,
    ]);
    if (isTauriRuntime()) {
      try {
        await invoke('open_in_browser', { url });
        return;
      } catch (err) {
        addLog(`[error] Browser launch failed: ${String(err)}`);
      }
    }
    window.open(url, '_blank', 'noopener,noreferrer');
  }

  function cweReferenceUrl(cweId: string): string {
    const num = cweId.replace(/[^0-9]/g, '');
    return num ? `https://cwe.mitre.org/data/definitions/${num}.html` : 'https://cwe.mitre.org/';
  }

  async function openProject(pathToOpen: string) {
    const trimmed = pathToOpen.trim();
    if (!trimmed) return;
    setProjectPath(trimmed);
    const updatedRecent = [trimmed, ...recentProjects.filter((p) => p !== trimmed)].slice(0, 6);
    setRecentProjects(updatedRecent);
    localStorage.setItem('sentinel_desktop_recent', JSON.stringify(updatedRecent));

    if (!isTauriRuntime()) {
      addLog(
        '[sentinel-desktop] Running in browser preview mode. Launch via `pnpm --filter @sentinel/desktop tauri:dev` for native Rust filesystem scanning.'
      );
      return;
    }

    try {
      const listed = await invoke<string[]>('list_project_files', { rootPath: trimmed });
      setFiles(listed);
      addLog(`[workspace] Loaded ${listed.length} files from ${trimmed}`);
    } catch (err) {
      addLog(`[error] ${String(err)}`);
    }
  }

  async function runLocalScan() {
    if (!projectPath.trim()) return;
    if (!isTauriRuntime()) {
      addLog('[info] Native Rust scanner requires Tauri desktop runtime.');
      return;
    }
    setScanning(true);
    try {
      const res = await invoke<LocalScanResult>('run_local_scan', { rootPath: projectPath.trim() });
      setScanResult(res);
      setLogs((prev) => [...prev, ...res.logs]);
      setNetworkLog((prev) => [
        ...prev,
        `[${new Date().toLocaleTimeString()}] Local scan of ${res.filesScanned} files — 0 external requests.`,
      ]);
      setWorkspaceTab('findings');
    } catch (err) {
      addLog(`[error] Scan failed: ${String(err)}`);
    } finally {
      setScanning(false);
    }
  }

  async function openFileInViewer(relPath: string, finding?: LocalFinding) {
    setActiveFile(relPath);
    if (finding) setSelectedFinding(finding);
    setWorkspaceTab('code');
    if (!isTauriRuntime()) return;
    try {
      const content = await invoke<string>('read_project_file', {
        rootPath: projectPath.trim(),
        relPath,
      });
      setFileContent(content);
    } catch (err) {
      setFileContent(`// Unable to read file: ${String(err)}`);
    }
  }

  async function approveAndApplyPatch(finding: LocalFinding) {
    if (!finding.suggestedLine || !isTauriRuntime()) return;
    try {
      await invoke<boolean>('apply_approved_patch', {
        rootPath: projectPath.trim(),
        relPath: finding.filePath,
        lineNumber: finding.startLine,
        patchedLine: finding.suggestedLine,
      });
      addLog(`[sentinel-fix] Applied user-approved patch to ${finding.filePath}:${finding.startLine}`);
      await openFileInViewer(finding.filePath, finding);
      await runLocalScan();
    } catch (err) {
      addLog(`[error] Failed to apply patch: ${String(err)}`);
    }
  }

  async function sendChat(e: React.FormEvent) {
    e.preventDefault();
    const q = chatInput.trim();
    if (!q) return;
    setChatInput('');
    const next = [...chatHistory, { role: 'user' as const, text: q }];
    setChatHistory(next);

    // Try local Ollama if reachable; otherwise deterministic local response
    try {
      setNetworkLog((prev) => [
        ...prev,
        `[${new Date().toLocaleTimeString()}] Local AI request → ${ollamaEndpoint}/api/chat`,
      ]);
      const res = await fetch(`${ollamaEndpoint.replace(/\/+$/, '')}/api/chat`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal: AbortSignal.timeout(15000),
        body: JSON.stringify({
          model: ollamaModel,
          stream: false,
          messages: [
            {
              role: 'system',
              content: `You are Sentinel Desktop AI. Local scan found ${scanResult?.findings.length ?? 0} issue(s). Selected finding: ${selectedFinding ? `${selectedFinding.title} at ${selectedFinding.filePath}:${selectedFinding.startLine}` : 'none'}.`,
            },
            { role: 'user', content: q },
          ],
        }),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = (await res.json()) as { message?: { content?: string } };
      setChatHistory([
        ...next,
        { role: 'assistant', text: data.message?.content ?? 'No response from Ollama.' },
      ]);
    } catch {
      const count = scanResult?.findings.length ?? 0;
      const fallback = selectedFinding
        ? `**${selectedFinding.title}** (${selectedFinding.cweId ?? selectedFinding.ruleId})\nFile: ${selectedFinding.filePath}:${selectedFinding.startLine}\n\nRemediation: ${selectedFinding.remediation}\n\n(Local Ollama at ${ollamaEndpoint} was unreachable; showing deterministic guidance.)`
        : `Local scan currently shows ${count} finding(s). Start Ollama locally (${ollamaEndpoint}) to enable full local LLM reasoning without uploading code.`;
      setChatHistory([...next, { role: 'assistant', text: fallback }]);
    }
  }

  const lines = fileContent.split(/\r?\n/);

  return (
    <div className="desk-root">
      {/* Top Native-style Titlebar */}
      <header className="desk-titlebar">
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <span
            style={{
              width: 22,
              height: 22,
              borderRadius: 5,
              background: 'var(--accent-primary)',
              color: '#fff',
              display: 'inline-flex',
              alignItems: 'center',
              justifyContent: 'center',
            }}
          >
            <Shield size={13} />
          </span>
          <strong style={{ fontSize: 13.5 }}>Sentinel Desktop</strong>
          <span className="s-badge s-badge-success">
            <Lock size={10} /> Local-First
          </span>
        </div>

        <form
          style={{ display: 'flex', alignItems: 'center', gap: 8, flex: 1, maxWidth: 580, margin: '0 16px' }}
          onSubmit={(e) => {
            e.preventDefault();
            void openProject(projectPath);
          }}
        >
          <input
            className="s-input mono"
            style={{ height: 28, fontSize: 12 }}
            value={projectPath}
            onChange={(e) => setProjectPath(e.target.value)}
            placeholder="/path/to/local/project"
          />
          <button type="submit" className="s-btn s-btn-sm">
            <FolderOpen size={13} /> Open
          </button>
          <button
            type="button"
            className="s-btn s-btn-sm s-btn-primary"
            disabled={scanning || !projectPath.trim()}
            onClick={() => void runLocalScan()}
          >
            <Play size={12} /> {scanning ? 'Scanning...' : 'Scan Local'}
          </button>
        </form>

        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
          <button
            className="s-btn s-btn-sm"
            onClick={() => void openInBrowser('http://localhost:5173', 'Sentinel Web')}
            title="Open Sentinel Web Platform in your default browser"
          >
            <ExternalLink size={12} /> Web Dashboard
          </button>
          <button
            className="s-btn s-btn-sm"
            onClick={() => void openInBrowser('http://localhost:5173/#integrations', 'GitHub OAuth')}
            title="Connect GitHub account via browser OAuth"
          >
            <ExternalLink size={12} /> GitHub OAuth
          </button>
          <button
            className="s-btn s-btn-ghost s-btn-sm"
            onClick={() => setTheme(theme === 'light' ? 'dark' : 'light')}
            aria-label="Toggle theme"
          >
            {theme === 'light' ? <Moon size={14} /> : <Sun size={14} />}
          </button>
        </div>
      </header>

      {/* 4-Pane Workspace */}
      <div className="desk-body">
        {/* Left Sidebar: Recent Projects & File Explorer */}
        <aside className="desk-left">
          <div className="pane-head">Recent Projects</div>
          <div style={{ padding: '4px 0', borderBottom: '1px solid var(--border-subtle)' }}>
            {recentProjects.length === 0 ? (
              <div style={{ padding: '8px 12px', fontSize: 12, color: 'var(--text-muted)' }}>
                Enter a local directory path above to open a project.
              </div>
            ) : (
              recentProjects.map((p) => (
                <button
                  key={p}
                  className={`tree-btn ${p === projectPath ? 'active' : ''}`}
                  onClick={() => void openProject(p)}
                >
                  <FolderOpen size={12} />
                  <span style={{ overflow: 'hidden', textOverflow: 'ellipsis' }}>{p}</span>
                </button>
              ))
            )}
          </div>

          <div className="pane-head">Files ({files.length})</div>
          <div style={{ flex: 1, overflowY: 'auto', padding: '4px 0' }}>
            {files.map((f) => (
              <button
                key={f}
                className={`tree-btn ${f === activeFile ? 'active' : ''}`}
                onClick={() => void openFileInViewer(f)}
              >
                <FileCode2 size={12} />
                <span style={{ overflow: 'hidden', textOverflow: 'ellipsis' }}>{f}</span>
              </button>
            ))}
          </div>
        </aside>

        {/* Center Main Workspace + Bottom Diagnostics Panel */}
        <div className="desk-center">
          <div className="s-tabs" style={{ padding: '0 14px', background: 'var(--bg-subtle)' }}>
            <button
              className={`s-tab ${workspaceTab === 'findings' ? 'active' : ''}`}
              onClick={() => setWorkspaceTab('findings')}
            >
              Scan Results ({scanResult?.findings.length ?? 0})
            </button>
            <button
              className={`s-tab ${workspaceTab === 'code' ? 'active' : ''}`}
              onClick={() => setWorkspaceTab('code')}
            >
              Code Viewer {activeFile ? `· ${activeFile}` : ''}
            </button>
          </div>

          <div className="desk-workspace">
            {workspaceTab === 'findings' ? (
              !scanResult ? (
                <div className="s-empty">
                  <Shield size={24} />
                  <div className="s-empty-title">Private Local Security Analysis</div>
                  <div className="s-empty-desc">
                    Open a local folder and click <strong>Scan Local</strong> to run Sentinel&apos;s
                    native Rust engine directly on your machine without uploading source code.
                  </div>
                </div>
              ) : (
                <table className="s-table">
                  <thead>
                    <tr>
                      <th>Severity</th>
                      <th>Finding</th>
                      <th>File</th>
                      <th>CWE</th>
                    </tr>
                  </thead>
                  <tbody>
                    {scanResult.findings.map((f) => (
                      <tr
                        key={f.id}
                        style={{ cursor: 'pointer' }}
                        onClick={() => void openFileInViewer(f.filePath, f)}
                      >
                        <td>
                          <span className={`s-badge s-badge-${f.severity}`}>{f.severity}</span>
                        </td>
                        <td style={{ fontWeight: 500 }}>{f.title}</td>
                        <td className="mono" style={{ fontSize: 12 }}>
                          {f.filePath}:{f.startLine}
                        </td>
                        <td className="mono" style={{ fontSize: 12 }}>
                          {f.cweId ? (
                            <button
                              className="s-btn s-btn-ghost s-btn-sm mono"
                              style={{ padding: '0 4px', height: 22 }}
                              onClick={(e) => {
                                e.stopPropagation();
                                void openInBrowser(cweReferenceUrl(f.cweId!), f.cweId!);
                              }}
                              title={`Open ${f.cweId} specification in browser`}
                            >
                              {f.cweId} <ExternalLink size={10} />
                            </button>
                          ) : (
                            '—'
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                {selectedFinding && selectedFinding.filePath === activeFile && (
                  <div className="s-panel s-panel-body" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                      <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                        <span className={`s-badge s-badge-${selectedFinding.severity}`}>
                          {selectedFinding.severity}
                        </span>
                        <strong>{selectedFinding.title}</strong>
                      </div>
                      {selectedFinding.suggestedLine && (
                        <button
                          className="s-btn s-btn-sm s-btn-primary"
                          onClick={() => void approveAndApplyPatch(selectedFinding)}
                        >
                          <Check size={12} /> Approve &amp; Apply Local Fix
                        </button>
                      )}
                    </div>
                    <div style={{ fontSize: 12.5, color: 'var(--text-secondary)' }}>
                      {selectedFinding.remediation}
                    </div>
                    {selectedFinding.suggestedLine && (
                      <pre className="s-code-block">
                        {`- ${lines[selectedFinding.startLine - 1] ?? ''}\n+ ${selectedFinding.suggestedLine}`}
                      </pre>
                    )}
                  </div>
                )}

                <div className="code-viewer">
                  {lines.map((line, i) => (
                    <div
                      key={i}
                      className={`code-line ${selectedFinding && selectedFinding.filePath === activeFile && selectedFinding.startLine === i + 1 ? 'highlight' : ''}`}
                    >
                      <span className="code-ln">{i + 1}</span>
                      <span style={{ whiteSpace: 'pre' }}>{line}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>

          {/* Bottom Diagnostics & Network Disclosure Panel */}
          <div className="desk-bottom">
            <div className="pane-head">
              <div style={{ display: 'flex', gap: 12 }}>
                <button
                  className="s-btn s-btn-ghost s-btn-sm"
                  style={{ fontWeight: bottomTab === 'logs' ? 700 : 500 }}
                  onClick={() => setBottomTab('logs')}
                >
                  <Terminal size={12} /> Scan Logs &amp; Diagnostics
                </button>
                <button
                  className="s-btn s-btn-ghost s-btn-sm"
                  style={{ fontWeight: bottomTab === 'network' ? 700 : 500 }}
                  onClick={() => setBottomTab('network')}
                >
                  <Lock size={12} /> Network Activity Disclosure
                </button>
              </div>
              <span className="mono" style={{ fontSize: 11 }}>
                {scanResult ? `${scanResult.filesScanned} files scanned` : 'Idle'}
              </span>
            </div>
            <pre
              className="mono"
              style={{
                flex: 1,
                margin: 0,
                padding: '8px 12px',
                fontSize: 11.5,
                overflow: 'auto',
                color: 'var(--text-secondary)',
              }}
            >
              {(bottomTab === 'logs' ? logs : networkLog).join('\n')}
            </pre>
          </div>
        </div>

        {/* Right Panel: Local AI Security Assistant */}
        <aside className="desk-right">
          <div className="pane-head">
            <span style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <Bot size={13} /> AI Security Assistant
            </span>
            <span className="s-badge">Ollama</span>
          </div>

          <div
            style={{
              padding: '8px 10px',
              borderBottom: '1px solid var(--border-subtle)',
              display: 'flex',
              flexDirection: 'column',
              gap: 6,
              fontSize: 11.5,
            }}
          >
            <div style={{ display: 'flex', gap: 6 }}>
              <input
                className="s-input mono"
                style={{ height: 26, fontSize: 11 }}
                value={ollamaEndpoint}
                onChange={(e) => setOllamaEndpoint(e.target.value)}
                title="Local Ollama Endpoint"
              />
              <input
                className="s-input mono"
                style={{ height: 26, fontSize: 11, width: 130 }}
                value={ollamaModel}
                onChange={(e) => setOllamaModel(e.target.value)}
                title="Model Name"
              />
            </div>
            <label style={{ display: 'flex', alignItems: 'center', gap: 6, color: 'var(--text-muted)' }}>
              <input
                type="checkbox"
                checked={cloudAiConsent}
                onChange={(e) => setCloudAiConsent(e.target.checked)}
              />
              Explicitly allow external cloud AI requests
            </label>
          </div>

          <div
            style={{
              flex: 1,
              overflowY: 'auto',
              padding: 12,
              display: 'flex',
              flexDirection: 'column',
              gap: 10,
            }}
          >
            {chatHistory.map((m, idx) => (
              <div
                key={idx}
                style={{
                  padding: '8px 10px',
                  borderRadius: 'var(--radius-md)',
                  fontSize: 12.5,
                  whiteSpace: 'pre-wrap',
                  background: m.role === 'user' ? 'var(--accent-primary)' : 'var(--bg-subtle)',
                  color: m.role === 'user' ? '#ffffff' : 'var(--text-primary)',
                  border: m.role === 'user' ? 'none' : '1px solid var(--border-subtle)',
                }}
              >
                {m.text}
              </div>
            ))}
          </div>

          <form
            onSubmit={sendChat}
            style={{
              padding: 10,
              borderTop: '1px solid var(--border-subtle)',
              display: 'flex',
              gap: 6,
            }}
          >
            <input
              className="s-input"
              style={{ height: 30, fontSize: 12.5 }}
              value={chatInput}
              onChange={(e) => setChatInput(e.target.value)}
              placeholder="Ask about a finding or fix..."
            />
            <button type="submit" className="s-btn s-btn-primary s-btn-sm">
              <Send size={13} />
            </button>
          </form>
        </aside>
      </div>
    </div>
  );
}
