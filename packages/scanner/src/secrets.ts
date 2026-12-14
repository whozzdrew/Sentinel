import type { Confidence, SecurityFinding, Severity } from '@sentinel/types';
import { computeFingerprint } from './sast.js';

interface SecretPattern {
  id: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  regex: RegExp;
  minEntropy?: number;
}

const SECRET_PATTERNS: SecretPattern[] = [
  {
    id: 'SNTL-SEC-AWS-001',
    title: 'Exposed AWS Access Key ID',
    severity: 'critical',
    confidence: 'confirmed',
    regex: /\b((?:AKIA|ASIA)[0-9A-Z]{16})\b/g,
  },
  {
    id: 'SNTL-SEC-GH-001',
    title: 'Exposed GitHub Personal Access Token',
    severity: 'critical',
    confidence: 'confirmed',
    regex: /\b(gh[pousr]_[A-Za-z0-9_]{36,})\b/g,
  },
  {
    id: 'SNTL-SEC-OPENAI-001',
    title: 'Exposed OpenAI API Key',
    severity: 'critical',
    confidence: 'confirmed',
    regex: /\b(sk-(?:proj-)?[A-Za-z0-9_-]{32,})\b/g,
  },
  {
    id: 'SNTL-SEC-ANTHROPIC-001',
    title: 'Exposed Anthropic API Key',
    severity: 'critical',
    confidence: 'confirmed',
    regex: /\b(sk-ant-[A-Za-z0-9_-]{32,})\b/g,
  },
  {
    id: 'SNTL-SEC-STRIPE-001',
    title: 'Exposed Stripe Live Secret Key',
    severity: 'critical',
    confidence: 'confirmed',
    regex: /\b(sk_live_[0-9a-zA-Z]{24,})\b/g,
  },
  {
    id: 'SNTL-SEC-SLACK-001',
    title: 'Exposed Slack Token',
    severity: 'high',
    confidence: 'confirmed',
    regex: /\b(xox[baprs]-[0-9A-Za-z-]{24,})\b/g,
  },
  {
    id: 'SNTL-SEC-PEM-001',
    title: 'Private Cryptographic Key Committed to Source',
    severity: 'critical',
    confidence: 'confirmed',
    regex: /(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)/g,
  },
  {
    id: 'SNTL-SEC-DB-001',
    title: 'Hardcoded Database Connection String with Credentials',
    severity: 'critical',
    confidence: 'high',
    regex: /\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s'"`]+:[^@\s'"`]{6,}@[^\s'"`]+)/gi,
  },
  {
    id: 'SNTL-SEC-GEN-001',
    title: 'Potential Hardcoded Secret or API Key',
    severity: 'high',
    confidence: 'medium',
    regex:
      /(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|db[_-]?password|jwt[_-]?secret)\s*[:=]\s*['"]([A-Za-z0-9_\-+/=]{20,})['"]/gi,
    minEntropy: 3.6,
  },
];

const PLACEHOLDER_INDICATORS = [
  'example',
  'placeholder',
  'changeme',
  'your_',
  'your-',
  'replace_me',
  'dummy',
  'test_key',
  'xxxx',
  '000000',
  '123456',
];

export function shannonEntropy(str: string): number {
  if (!str.length) return 0;
  const freq = new Map<string, number>();
  for (const ch of str) {
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / str.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

/**
 * Redacts a discovered secret so plaintext credentials are never persisted
 * in scan logs, database records, or reports.
 */
export function redactSecret(secret: string): string {
  if (secret.startsWith('-----BEGIN')) {
    return `${secret.slice(0, 27)}...[REDACTED]`;
  }
  if (secret.length <= 8) {
    return '[REDACTED]';
  }
  return `${secret.slice(0, 4)}${'*'.repeat(Math.min(12, secret.length - 6))}${secret.slice(-2)}`;
}

function isLikelyPlaceholder(value: string): boolean {
  const lower = value.toLowerCase();
  return PLACEHOLDER_INDICATORS.some((p) => lower.includes(p));
}

export function runSecretScanOnFile(filePath: string, content: string): SecurityFinding[] {
  const lines = content.split(/\r?\n/);
  const findings: SecurityFinding[] = [];
  const now = new Date().toISOString();

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const lineNumber = i + 1;

    for (const pattern of SECRET_PATTERNS) {
      pattern.regex.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = pattern.regex.exec(line)) !== null) {
        const rawSecret = match[1] ?? match[0];
        if (isLikelyPlaceholder(rawSecret)) continue;
        if (pattern.minEntropy && shannonEntropy(rawSecret) < pattern.minEntropy) {
          continue;
        }

        const redacted = redactSecret(rawSecret);
        const redactedLine = line.replace(rawSecret, redacted);
        const fingerprint = computeFingerprint([
          pattern.id,
          filePath,
          String(lineNumber),
          redacted,
        ]);
        const id = `fnd_${fingerprint}`;

        findings.push({
          id,
          ruleId: pattern.id,
          title: pattern.title,
          severity: pattern.severity,
          confidence: pattern.confidence,
          category: 'secret',
          status: 'open',
          cweId: 'CWE-798',
          owaspCategory: 'A07:2021 Identification and Authentication Failures',
          location: {
            filePath,
            startLine: lineNumber,
            endLine: lineNumber,
            snippet: `${lineNumber} | ${redactedLine.trim()}`,
          },
          description:
            'A credential, token, or private key was detected in source code. Sentinel has redacted the secret value from all logs and findings.',
          evidence: `Detected credential pattern (${redacted})`,
          impact:
            'Anyone with read access to the repository, build artifacts, or git history can use this credential to access external services or databases.',
          remediation:
            'Immediately revoke and rotate the exposed credential. Move secrets to environment variables or a dedicated secret manager, and purge the value from git history.',
          fingerprint,
          source: 'deterministic',
          createdAt: now,
          updatedAt: now,
        });
      }
    }
  }

  return findings;
}
