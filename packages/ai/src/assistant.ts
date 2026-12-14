import type { SecurityFinding } from '@sentinel/types';
import { createAIProvider, type ChatMessage, type ProviderCredentials } from './providers.js';

export interface AssistantContext {
  projectName?: string;
  findings: SecurityFinding[];
  selectedFinding?: SecurityFinding;
  codeExcerpt?: string;
}

export interface AssistantReply {
  content: string;
  provider: string;
  model: string;
}

function buildDeterministicSecurityAnswer(question: string, ctx: AssistantContext): string {
  const q = question.toLowerCase();
  const open = ctx.findings.filter((f) => f.status === 'open');
  const critical = open.filter((f) => f.severity === 'critical');
  const high = open.filter((f) => f.severity === 'high');
  const secrets = open.filter((f) => f.category === 'secret');
  const deps = open.filter((f) => f.category === 'dependency');

  if (ctx.selectedFinding && (q.includes('explain') || q.includes('why') || q.includes('fix'))) {
    const f = ctx.selectedFinding;
    return [
      `### ${f.title} (${f.severity.toUpperCase()} · ${f.cweId ?? f.ruleId})`,
      `**Location:** \`${f.location.filePath}:${f.location.startLine}\``,
      '',
      `**Root Cause:** ${f.description}`,
      '',
      `**Security Impact:** ${f.impact}`,
      '',
      `**Recommended Remediation:** ${f.remediation}`,
      '',
      `_Running in local deterministic analysis mode. Configure an AI provider (Ollama, OpenAI, or Anthropic) in Settings / Integrations for deep conversational code reasoning._`,
    ].join('\n');
  }

  if (q.includes('prioritize') || q.includes('first') || q.includes('secure')) {
    if (open.length === 0) {
      return `No open security findings are currently recorded${ctx.projectName ? ` for **${ctx.projectName}**` : ''}. Note that an absence of findings does not guarantee complete security—ensure you run full SAST, dependency, and manual threat-model reviews regularly.`;
    }
    const top = [...open]
      .sort((a, b) => {
        const order = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
        return order[b.severity] - order[a.severity];
      })
      .slice(0, 5);

    const lines = [
      `### Security Posture Summary${ctx.projectName ? ` — ${ctx.projectName}` : ''}`,
      `You currently have **${open.length}** open finding(s): **${critical.length} Critical**, **${high.length} High**, **${secrets.length} Exposed Secret(s)**, and **${deps.length} Vulnerable Dependency(ies)**.`,
      '',
      '#### Top Priorities to Remediate First:',
      ...top.map(
        (f, i) =>
          `${i + 1}. **[${f.severity.toUpperCase()}] ${f.title}** in \`${f.location.filePath}:${f.location.startLine}\` — ${f.remediation}`
      ),
      '',
      `_Deterministic analysis mode active. Connect Ollama (local) or an external AI provider in Integrations for deeper codebase Q&A._`,
    ];
    return lines.join('\n');
  }

  if (q.includes('dependenc')) {
    if (deps.length === 0) {
      return 'No known vulnerable dependencies were detected in the scanned manifests.';
    }
    return [
      `### Dependency Vulnerabilities (${deps.length})`,
      ...deps.map(
        (d) =>
          `- **${d.packageName}@${d.packageVersion}** (${d.cveId}, ${d.severity.toUpperCase()}) → upgrade to \`${d.fixedVersion}\``
      ),
    ].join('\n');
  }

  return [
    `Analyzed **${open.length}** open finding(s)${ctx.projectName ? ` in **${ctx.projectName}**` : ''} (${critical.length} critical, ${high.length} high).`,
    open.length > 0
      ? `Most urgent issue: **${open[0].title}** at \`${open[0].location.filePath}:${open[0].location.startLine}\` (${open[0].cweId ?? open[0].ruleId}).`
      : 'Run a security scan on a repository or local project to inspect concrete vulnerabilities.',
    '',
    '_Configure Ollama (local) or OpenAI/Anthropic in Integrations to unlock full LLM-assisted security reasoning._',
  ].join('\n\n');
}

export async function askSecurityAssistant(
  question: string,
  history: ChatMessage[],
  context: AssistantContext,
  aiProvider?: ProviderCredentials
): Promise<AssistantReply> {
  if (!aiProvider) {
    return {
      content: buildDeterministicSecurityAnswer(question, context),
      provider: 'sentinel-deterministic',
      model: 'rule-engine-v1',
    };
  }

  const client = createAIProvider(aiProvider);
  const findingsSummary = context.findings
    .slice(0, 25)
    .map(
      (f) =>
        `- [${f.severity.toUpperCase()}][${f.status}] ${f.title} (${f.cweId ?? f.ruleId}) at ${f.location.filePath}:${f.location.startLine}: ${f.description}`
    )
    .join('\n');

  const systemPrompt = [
    'You are Sentinel AI, a senior application security engineer.',
    'You must ground every answer in the real scan findings and code context provided below.',
    'Never invent vulnerabilities that are not evidenced, and never claim an application is 100% secure.',
    'Be concise, technical, and actionable.',
    context.projectName ? `Project: ${context.projectName}` : '',
    findingsSummary ? `\nActive Findings:\n${findingsSummary}` : '\nActive Findings: None recorded yet.',
    context.selectedFinding
      ? `\nSelected Finding Detail:\n${JSON.stringify(context.selectedFinding, null, 2)}`
      : '',
    context.codeExcerpt ? `\nRelevant Code Excerpt:\n\`\`\`\n${context.codeExcerpt.slice(0, 4000)}\n\`\`\`` : '',
  ]
    .filter(Boolean)
    .join('\n');

  const messages: ChatMessage[] = [
    { role: 'system', content: systemPrompt },
    ...history.slice(-8),
    { role: 'user', content: question },
  ];

  const result = await client.complete(messages);
  return {
    content: result.content,
    provider: result.provider,
    model: result.model,
  };
}
