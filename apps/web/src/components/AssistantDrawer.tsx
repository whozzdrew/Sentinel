import type { SecurityFinding } from '@sentinel/types';
import { Bot, Send, X } from 'lucide-react';
import { useState } from 'react';
import { apiFetch } from '../lib/api';

interface Message {
  role: 'user' | 'assistant';
  content: string;
  meta?: string;
}

const SUGGESTED_PROMPTS = [
  'Which problems should I prioritize first?',
  'Is my application secure based on recent scans?',
  'Review my vulnerable dependencies.',
];

export function AssistantDrawer({
  open,
  onClose,
  contextFinding,
}: {
  open: boolean;
  onClose: () => void;
  contextFinding?: SecurityFinding;
}) {
  const [messages, setMessages] = useState<Message[]>([
    {
      role: 'assistant',
      content:
        'Sentinel AI Security Assistant is ready. Ask about vulnerabilities, remediation priorities, dependencies, or a specific finding.',
    },
  ]);
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);

  if (!open) return null;

  async function sendQuestion(text: string) {
    const q = text.trim();
    if (!q || loading) return;
    const nextHistory = [...messages, { role: 'user' as const, content: q }];
    setMessages(nextHistory);
    setInput('');
    setLoading(true);
    try {
      const res = await apiFetch<{ content: string; provider: string; model: string }>(
        '/api/v1/assistant/chat',
        {
          method: 'POST',
          body: JSON.stringify({
            question: q,
            history: nextHistory.slice(-6).map((m) => ({ role: m.role, content: m.content })),
            findingId: contextFinding?.id,
          }),
        }
      );
      setMessages([
        ...nextHistory,
        { role: 'assistant', content: res.content, meta: `${res.provider} · ${res.model}` },
      ]);
    } catch (e) {
      setMessages([
        ...nextHistory,
        {
          role: 'assistant',
          content: `Error: ${e instanceof Error ? e.message : 'Assistant request failed.'}`,
        },
      ]);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="s-drawer-overlay" onClick={onClose}>
      <aside className="s-drawer" onClick={(e) => e.stopPropagation()}>
        <div className="s-panel-header">
          <div className="row-gap">
            <Bot size={16} />
            <span className="s-panel-title">Sentinel AI Assistant</span>
          </div>
          <button className="s-btn s-btn-ghost s-btn-sm" onClick={onClose} aria-label="Close">
            <X size={16} />
          </button>
        </div>

        {contextFinding && (
          <div
            style={{
              padding: '8px 16px',
              background: 'var(--accent-subtle)',
              borderBottom: '1px solid var(--border-subtle)',
              fontSize: 12,
              color: 'var(--accent-text)',
            }}
          >
            Context: <strong>{contextFinding.title}</strong> ({contextFinding.location.filePath}:
            {contextFinding.location.startLine})
          </div>
        )}

        <div className="chat-messages">
          {messages.map((m, i) => (
            <div key={i} className={`chat-bubble ${m.role}`}>
              <div>{m.content}</div>
              {m.meta && (
                <div style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 6 }}>{m.meta}</div>
              )}
            </div>
          ))}
          {loading && (
            <div className="chat-bubble assistant" style={{ color: 'var(--text-muted)' }}>
              Analyzing security context...
            </div>
          )}
        </div>

        <div
          style={{
            padding: '10px 14px',
            borderTop: '1px solid var(--border-subtle)',
            display: 'flex',
            flexDirection: 'column',
            gap: 8,
          }}
        >
          <div className="row-gap">
            {SUGGESTED_PROMPTS.map((p) => (
              <button
                key={p}
                className="s-btn s-btn-sm"
                style={{ fontSize: 11.5 }}
                onClick={() => sendQuestion(p)}
                disabled={loading}
              >
                {p}
              </button>
            ))}
          </div>
          <form
            className="row-gap"
            onSubmit={(e) => {
              e.preventDefault();
              void sendQuestion(input);
            }}
          >
            <input
              className="s-input"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Ask Sentinel about vulnerabilities, fixes, or code..."
            />
            <button type="submit" className="s-btn s-btn-primary" disabled={loading || !input.trim()}>
              <Send size={14} />
            </button>
          </form>
        </div>
      </aside>
    </div>
  );
}
