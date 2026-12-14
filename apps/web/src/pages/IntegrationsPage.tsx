import type { AIProviderConfig, AIProviderType } from '@sentinel/types';
import { Cpu, GitBranch, Plus, Trash2 } from 'lucide-react';
import { useEffect, useState } from 'react';
import { apiFetch } from '../lib/api';

interface IntegrationStatus {
  github: {
    oauthConfigured: boolean;
    connected: boolean;
    login: string | null;
    webhookEndpoint: string;
  };
  gitlab: { status: string; connected: boolean; message: string };
  bitbucket: { status: string; connected: boolean; message: string };
}

export function IntegrationsPage() {
  const [status, setStatus] = useState<IntegrationStatus | null>(null);
  const [providers, setProviders] = useState<AIProviderConfig[]>([]);
  const [providerType, setProviderType] = useState<AIProviderType>('ollama');
  const [name, setName] = useState('Local Ollama');
  const [endpoint, setEndpoint] = useState('http://localhost:11434');
  const [model, setModel] = useState('qwen2.5-coder:14b');
  const [apiKey, setApiKey] = useState('');
  const [allowCloud, setAllowCloud] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);

  async function load() {
    const [st, pr] = await Promise.all([
      apiFetch<IntegrationStatus>('/api/v1/integrations/status'),
      apiFetch<{ providers: AIProviderConfig[] }>('/api/v1/ai-providers'),
    ]);
    setStatus(st);
    setProviders(pr.providers);
  }

  useEffect(() => {
    void load();
  }, []);

  function onProviderTypeChange(t: AIProviderType) {
    setProviderType(t);
    if (t === 'ollama') {
      setName('Local Ollama');
      setEndpoint('http://localhost:11434');
      setModel('qwen2.5-coder:14b');
    } else if (t === 'openai') {
      setName('OpenAI');
      setEndpoint('https://api.openai.com/v1');
      setModel('gpt-4.1');
    } else if (t === 'anthropic') {
      setName('Anthropic Claude');
      setEndpoint('https://api.anthropic.com');
      setModel('claude-sonnet-4-20250514');
    } else {
      setName('OpenAI-Compatible');
      setEndpoint('http://localhost:1234/v1');
      setModel('local-model');
    }
  }

  async function addProvider(e: React.FormEvent) {
    e.preventDefault();
    setMsg(null);
    try {
      await apiFetch('/api/v1/ai-providers', {
        method: 'POST',
        body: JSON.stringify({
          provider: providerType,
          name,
          endpoint,
          model,
          apiKey: apiKey.trim() || undefined,
          allowCloudSourceUpload: allowCloud,
          isDefault: true,
        }),
      });
      setApiKey('');
      setMsg('AI provider saved with AES-256-GCM encrypted credentials.');
      await load();
    } catch (err) {
      setMsg(err instanceof Error ? err.message : 'Failed to save provider');
    }
  }

  async function connectGitHub() {
    setMsg(null);
    try {
      const res = await apiFetch<{ authorizeUrl: string }>('/api/v1/integrations/github/connect');
      window.location.href = res.authorizeUrl;
    } catch (err) {
      setMsg(err instanceof Error ? err.message : 'GitHub OAuth unavailable');
    }
  }

  return (
    <div className="stack-md">
      <div>
        <h2 style={{ margin: 0, fontSize: 16 }}>Integrations &amp; AI Providers</h2>
        <p style={{ margin: '2px 0 0', color: 'var(--text-secondary)', fontSize: 13 }}>
          Connect source code hosts and configure local or external AI models for contextual
          security analysis.
        </p>
      </div>

      {msg && (
        <div
          className="s-panel s-panel-body"
          style={{ borderColor: 'var(--accent-border)', background: 'var(--accent-subtle)', color: 'var(--accent-text)' }}
        >
          {msg}
        </div>
      )}

      {/* Source Providers */}
      <div className="grid-3">
        <div className="s-panel s-panel-body stack-sm">
          <div className="row-between">
            <div className="row-gap">
              <GitBranch size={15} />
              <strong>GitHub</strong>
            </div>
            <span
              className={`s-badge ${status?.github.connected ? 's-badge-success' : ''}`}
            >
              {status?.github.connected ? `Connected (${status.github.login})` : 'Not Connected'}
            </span>
          </div>
          <p style={{ margin: 0, fontSize: 12.5, color: 'var(--text-secondary)' }}>
            OAuth repository sync and HMAC-SHA256 verified webhooks for automated PR security
            reviews.
          </p>
          <div className="mono" style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
            Webhook: {status?.github.webhookEndpoint ?? '/api/v1/webhooks/github'}
          </div>
          <button className="s-btn s-btn-primary s-btn-sm" onClick={() => void connectGitHub()}>
            {status?.github.oauthConfigured ? 'Connect GitHub OAuth' : 'Configure GitHub OAuth'}
          </button>
        </div>

        <div className="s-panel s-panel-body stack-sm">
          <div className="row-between">
            <strong>GitLab</strong>
            <span className="s-badge">Architecture Ready</span>
          </div>
          <p style={{ margin: 0, fontSize: 12.5, color: 'var(--text-secondary)' }}>
            {status?.gitlab.message ?? 'Adapter interface ready for GitLab OAuth & MR webhooks.'}
          </p>
          <button className="s-btn s-btn-sm" disabled>
            Unavailable in Current Environment
          </button>
        </div>

        <div className="s-panel s-panel-body stack-sm">
          <div className="row-between">
            <strong>Bitbucket</strong>
            <span className="s-badge">Architecture Ready</span>
          </div>
          <p style={{ margin: 0, fontSize: 12.5, color: 'var(--text-secondary)' }}>
            {status?.bitbucket.message ??
              'Adapter interface ready for Bitbucket Cloud & Server webhooks.'}
          </p>
          <button className="s-btn s-btn-sm" disabled>
            Unavailable in Current Environment
          </button>
        </div>
      </div>

      {/* AI Provider Architecture */}
      <div className="grid-2" style={{ alignItems: 'start' }}>
        <div className="s-panel">
          <div className="s-panel-header">
            <div className="row-gap">
              <Cpu size={15} />
              <span className="s-panel-title">Configure AI Provider</span>
            </div>
          </div>
          <form className="s-panel-body stack-sm" onSubmit={addProvider}>
            <div className="s-field">
              <label className="s-label">Provider Type</label>
              <select
                className="s-select"
                value={providerType}
                onChange={(e) => onProviderTypeChange(e.target.value as AIProviderType)}
              >
                <option value="ollama">Ollama (Local, Private)</option>
                <option value="openai">OpenAI</option>
                <option value="anthropic">Anthropic</option>
                <option value="openai_compatible">OpenAI-Compatible Endpoint</option>
              </select>
            </div>
            <div className="grid-2">
              <div className="s-field">
                <label className="s-label">Display Name</label>
                <input className="s-input" required value={name} onChange={(e) => setName(e.target.value)} />
              </div>
              <div className="s-field">
                <label className="s-label">Model ID</label>
                <input className="s-input mono" required value={model} onChange={(e) => setModel(e.target.value)} />
              </div>
            </div>
            <div className="s-field">
              <label className="s-label">API Endpoint</label>
              <input
                className="s-input mono"
                required
                value={endpoint}
                onChange={(e) => setEndpoint(e.target.value)}
              />
            </div>
            {providerType !== 'ollama' && (
              <div className="s-field">
                <label className="s-label">API Key (encrypted at rest)</label>
                <input
                  type="password"
                  className="s-input mono"
                  value={apiKey}
                  onChange={(e) => setApiKey(e.target.value)}
                  placeholder="sk-..."
                />
              </div>
            )}
            <label className="row-gap" style={{ fontSize: 12.5, cursor: 'pointer', marginTop: 4 }}>
              <input
                type="checkbox"
                checked={allowCloud}
                onChange={(e) => setAllowCloud(e.target.checked)}
              />
              Explicitly allow sending code snippets to this provider for AI analysis
            </label>
            <div style={{ marginTop: 6 }}>
              <button type="submit" className="s-btn s-btn-primary">
                <Plus size={14} /> Save Provider
              </button>
            </div>
          </form>
        </div>

        <div className="s-panel">
          <div className="s-panel-header">
            <span className="s-panel-title">Configured Providers ({providers.length})</span>
          </div>
          {providers.length === 0 ? (
            <div className="s-empty">
              <div className="s-empty-title">Deterministic engine active</div>
              <div className="s-empty-desc">
                No external AI provider configured yet. Sentinel runs full deterministic SAST,
                secret, dependency, and config analysis out of the box.
              </div>
            </div>
          ) : (
            <div className="s-table-wrap">
              <table className="s-table">
                <thead>
                  <tr>
                    <th>Provider</th>
                    <th>Model</th>
                    <th>Key</th>
                    <th></th>
                  </tr>
                </thead>
                <tbody>
                  {providers.map((p) => (
                    <tr key={p.id}>
                      <td>
                        <div style={{ fontWeight: 500 }}>{p.name}</div>
                        <div className="mono" style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                          {p.endpoint}
                        </div>
                      </td>
                      <td className="mono" style={{ fontSize: 12 }}>
                        {p.model}
                      </td>
                      <td>
                        <span className="s-badge">{p.hasApiKey ? 'Encrypted' : 'Local'}</span>
                      </td>
                      <td style={{ textAlign: 'right' }}>
                        <button
                          className="s-btn s-btn-ghost s-btn-sm"
                          onClick={async () => {
                            await apiFetch(`/api/v1/ai-providers/${p.id}`, { method: 'DELETE' });
                            await load();
                          }}
                        >
                          <Trash2 size={13} />
                        </button>
                      </td>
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
