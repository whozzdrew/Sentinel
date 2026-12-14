import type { AIProviderType } from '@sentinel/types';

export interface ChatMessage {
  role: 'system' | 'user' | 'assistant';
  content: string;
}

export interface ProviderCredentials {
  provider: AIProviderType;
  endpoint: string;
  model: string;
  apiKey?: string;
  maxTokens?: number;
}

export interface AICompletionResult {
  content: string;
  provider: AIProviderType;
  model: string;
  usage?: {
    promptTokens?: number;
    completionTokens?: number;
  };
}

export interface AIProviderClient {
  complete(messages: ChatMessage[], options?: { temperature?: number; maxTokens?: number }): Promise<AICompletionResult>;
}

class OpenAICompatibleClient implements AIProviderClient {
  constructor(private readonly creds: ProviderCredentials) {}

  async complete(
    messages: ChatMessage[],
    options?: { temperature?: number; maxTokens?: number }
  ): Promise<AICompletionResult> {
    const base = this.creds.endpoint.replace(/\/+$/, '');
    const url = base.endsWith('/chat/completions') ? base : `${base}/chat/completions`;
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
    };
    if (this.creds.apiKey) {
      headers.Authorization = `Bearer ${this.creds.apiKey}`;
    }

    const res = await fetch(url, {
      method: 'POST',
      headers,
      signal: AbortSignal.timeout(45000),
      body: JSON.stringify({
        model: this.creds.model,
        messages,
        temperature: options?.temperature ?? 0.1,
        max_tokens: options?.maxTokens ?? this.creds.maxTokens ?? 2048,
      }),
    });

    if (!res.ok) {
      const text = await res.text().catch(() => '');
      throw new Error(`OpenAI-compatible API error (${res.status}): ${text.slice(0, 300)}`);
    }

    const data = (await res.json()) as {
      choices?: Array<{ message?: { content?: string } }>;
      usage?: { prompt_tokens?: number; completion_tokens?: number };
    };
    const content = data.choices?.[0]?.message?.content?.trim();
    if (!content) {
      throw new Error('AI provider returned an empty completion.');
    }

    return {
      content,
      provider: this.creds.provider,
      model: this.creds.model,
      usage: {
        promptTokens: data.usage?.prompt_tokens,
        completionTokens: data.usage?.completion_tokens,
      },
    };
  }
}

class AnthropicClient implements AIProviderClient {
  constructor(private readonly creds: ProviderCredentials) {}

  async complete(
    messages: ChatMessage[],
    options?: { temperature?: number; maxTokens?: number }
  ): Promise<AICompletionResult> {
    if (!this.creds.apiKey) {
      throw new Error('Anthropic API key is required.');
    }
    const base = this.creds.endpoint.replace(/\/+$/, '');
    const url = base.endsWith('/messages') ? base : `${base}/v1/messages`;

    const systemMsg = messages
      .filter((m) => m.role === 'system')
      .map((m) => m.content)
      .join('\n\n');
    const nonSystem = messages
      .filter((m) => m.role !== 'system')
      .map((m) => ({ role: m.role, content: m.content }));

    const res = await fetch(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-api-key': this.creds.apiKey,
        'anthropic-version': '2023-06-01',
      },
      signal: AbortSignal.timeout(45000),
      body: JSON.stringify({
        model: this.creds.model,
        system: systemMsg || undefined,
        messages: nonSystem,
        temperature: options?.temperature ?? 0.1,
        max_tokens: options?.maxTokens ?? this.creds.maxTokens ?? 2048,
      }),
    });

    if (!res.ok) {
      const text = await res.text().catch(() => '');
      throw new Error(`Anthropic API error (${res.status}): ${text.slice(0, 300)}`);
    }

    const data = (await res.json()) as {
      content?: Array<{ type: string; text?: string }>;
      usage?: { input_tokens?: number; output_tokens?: number };
    };
    const content = data.content
      ?.filter((b) => b.type === 'text' && b.text)
      .map((b) => b.text)
      .join('\n')
      .trim();

    if (!content) {
      throw new Error('Anthropic returned an empty response.');
    }

    return {
      content,
      provider: 'anthropic',
      model: this.creds.model,
      usage: {
        promptTokens: data.usage?.input_tokens,
        completionTokens: data.usage?.output_tokens,
      },
    };
  }
}

class OllamaClient implements AIProviderClient {
  constructor(private readonly creds: ProviderCredentials) {}

  async complete(
    messages: ChatMessage[],
    options?: { temperature?: number; maxTokens?: number }
  ): Promise<AICompletionResult> {
    const base = this.creds.endpoint.replace(/\/+$/, '');
    const url = base.endsWith('/api/chat') ? base : `${base}/api/chat`;

    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      signal: AbortSignal.timeout(60000),
      body: JSON.stringify({
        model: this.creds.model,
        messages,
        stream: false,
        options: {
          temperature: options?.temperature ?? 0.1,
          num_predict: options?.maxTokens ?? this.creds.maxTokens ?? 2048,
        },
      }),
    });

    if (!res.ok) {
      const text = await res.text().catch(() => '');
      throw new Error(`Ollama API error (${res.status}): ${text.slice(0, 300)}`);
    }

    const data = (await res.json()) as {
      message?: { content?: string };
      prompt_eval_count?: number;
      eval_count?: number;
    };
    const content = data.message?.content?.trim();
    if (!content) {
      throw new Error('Ollama returned an empty response.');
    }

    return {
      content,
      provider: 'ollama',
      model: this.creds.model,
      usage: {
        promptTokens: data.prompt_eval_count,
        completionTokens: data.eval_count,
      },
    };
  }
}

export function createAIProvider(creds: ProviderCredentials): AIProviderClient {
  switch (creds.provider) {
    case 'anthropic':
      return new AnthropicClient(creds);
    case 'ollama':
      return new OllamaClient(creds);
    case 'openai':
    case 'openai_compatible':
    default:
      return new OpenAICompatibleClient(creds);
  }
}
