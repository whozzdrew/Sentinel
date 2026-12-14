import crypto from 'node:crypto';
import { scanFileContent } from '@sentinel/scanner';
import type { SecurityFinding, SuggestedPatch } from '@sentinel/types';
import { createAIProvider, type ProviderCredentials } from './providers.js';

export function buildUnifiedDiff(
  filePath: string,
  startLine: number,
  originalCode: string,
  patchedCode: string
): string {
  const origLines = originalCode.split(/\r?\n/);
  const nextLines = patchedCode.split(/\r?\n/);
  const removed = origLines.map((l) => `-${l}`).join('\n');
  const added = nextLines.map((l) => `+${l}`).join('\n');
  return [
    `--- a/${filePath}`,
    `+++ b/${filePath}`,
    `@@ -${startLine},${origLines.length} +${startLine},${nextLines.length} @@`,
    removed,
    added,
  ].join('\n');
}

export interface GenerateFixOptions {
  finding: SecurityFinding;
  fileContent: string;
  aiProvider?: ProviderCredentials;
}

export async function generateValidatedPatch(
  options: GenerateFixOptions
): Promise<SuggestedPatch> {
  const { finding, fileContent, aiProvider } = options;
  const lines = fileContent.split(/\r?\n/);
  const targetIdx = Math.max(0, finding.location.startLine - 1);
  const originalLine = lines[targetIdx] ?? finding.evidence;
  const now = new Date().toISOString();

  // 1. If the deterministic scanner already produced a validated patch, re-validate against actual file line
  if (finding.suggestedPatch) {
    const testContent = lines
      .map((l, i) => (i === targetIdx ? finding.suggestedPatch!.patchedCode : l))
      .join('\n');
    const remaining = scanFileContent(finding.location.filePath, testContent).filter(
      (f) => f.ruleId === finding.ruleId && f.location.startLine === finding.location.startLine
    );
    return {
      ...finding.suggestedPatch,
      validated: remaining.length === 0,
      validationNotes:
        remaining.length === 0
          ? 'Re-scanned patched file: original vulnerability rule no longer triggers.'
          : 'Patch requires manual review; rule still matches after substitution.',
    };
  }

  // 2. If an AI provider is configured, request a targeted security patch
  if (aiProvider) {
    const client = createAIProvider(aiProvider);
    const contextStart = Math.max(0, targetIdx - 8);
    const contextEnd = Math.min(lines.length, targetIdx + 8);
    const contextWindow = lines.slice(contextStart, contextEnd).join('\n');

    const resp = await client.complete([
      {
        role: 'system',
        content:
          'You are Sentinel Fix, an automated security remediation engine. Given a vulnerability finding and surrounding code, output ONLY valid JSON with keys: "patchedLine" (the corrected replacement for the vulnerable line/block) and "explanation" (clear technical rationale). Never introduce placeholders or unsafe workarounds.',
      },
      {
        role: 'user',
        content: `Finding: ${finding.title} (${finding.cweId ?? finding.ruleId})\nFile: ${finding.location.filePath}:${finding.location.startLine}\nDescription: ${finding.description}\nRemediation guidance: ${finding.remediation}\n\nVulnerable line:\n${originalLine}\n\nSurrounding context:\n${contextWindow}`,
      },
    ]);

    const jsonMatch = resp.content.match(/\{[\s\S]*\}/);
    if (jsonMatch) {
      const parsed = JSON.parse(jsonMatch[0]) as {
        patchedLine?: string;
        explanation?: string;
      };
      if (parsed.patchedLine && parsed.patchedLine !== originalLine) {
        const patchedContent = lines
          .map((l, i) => (i === targetIdx ? parsed.patchedLine! : l))
          .join('\n');
        const remaining = scanFileContent(finding.location.filePath, patchedContent).filter(
          (f) => f.ruleId === finding.ruleId && f.location.startLine === finding.location.startLine
        );
        const patchId = `pat_${crypto.randomBytes(6).toString('hex')}`;
        return {
          id: patchId,
          findingId: finding.id,
          filePath: finding.location.filePath,
          originalCode: originalLine,
          patchedCode: parsed.patchedLine,
          unifiedDiff: buildUnifiedDiff(
            finding.location.filePath,
            finding.location.startLine,
            originalLine,
            parsed.patchedLine
          ),
          explanation: parsed.explanation ?? finding.remediation,
          validated: remaining.length === 0,
          validationNotes:
            remaining.length === 0
              ? `Validated via Sentinel re-scan (${aiProvider.provider}/${aiProvider.model}). Verify functional tests before applying.`
              : 'AI patch generated, but deterministic rule still matched. Manual verification required.',
          status: 'proposed',
          createdAt: now,
        };
      }
    }
  }

  // 3. Deterministic remediation fallback when no AI provider is configured
  let patchedLine = originalLine;
  let explanation = finding.remediation;

  if (finding.ruleId === 'SNTL-SAST-CRYPTO-001') {
    patchedLine = originalLine.replace(/md5|sha1/gi, 'sha256');
    explanation = 'Replaced broken hash algorithm with SHA-256.';
  } else if (finding.ruleId === 'SNTL-SAST-TLS-001') {
    patchedLine = originalLine
      .replace(/rejectUnauthorized\s*:\s*false/g, 'rejectUnauthorized: true')
      .replace(/verify\s*=\s*False/g, 'verify=True')
      .replace(/InsecureSkipVerify\s*:\s*true/g, 'InsecureSkipVerify: false');
    explanation = 'Re-enabled strict TLS certificate verification.';
  } else if (finding.ruleId === 'SNTL-SAST-XSS-001' && originalLine.includes('.innerHTML')) {
    patchedLine = originalLine.replace('.innerHTML', '.textContent');
    explanation = 'Replaced `.innerHTML` with `.textContent` to prevent DOM XSS.';
  } else if (finding.ruleId === 'SNTL-CFG-DOCKER-002') {
    patchedLine = 'USER 10001:10001';
    explanation = 'Switched container runtime user from root to unprivileged UID 10001.';
  } else if (finding.ruleId === 'SNTL-CFG-K8S-001') {
    patchedLine = originalLine.replace(/privileged\s*:\s*true/i, 'privileged: false');
    explanation = 'Disabled privileged container execution in Kubernetes securityContext.';
  } else if (finding.ruleId === 'SNTL-CFG-ENV-001') {
    patchedLine = originalLine.replace(/true|1/i, 'false');
    explanation = 'Disabled debug mode in configuration.';
  } else if (finding.category === 'dependency' && finding.packageName && finding.fixedVersion) {
    patchedLine = originalLine.replace(finding.packageVersion ?? '', `^${finding.fixedVersion}`);
    explanation = `Upgraded ${finding.packageName} to patched version ${finding.fixedVersion} to remediate ${finding.cveId}.`;
  } else {
    throw new Error(
      `Automatic patch generation for ${finding.ruleId} requires a configured AI provider (OpenAI, Anthropic, or Ollama) to safely rewrite surrounding code.`
    );
  }

  const testContent = lines.map((l, i) => (i === targetIdx ? patchedLine : l)).join('\n');
  const remaining = scanFileContent(finding.location.filePath, testContent).filter(
    (f) => f.ruleId === finding.ruleId && f.location.startLine === finding.location.startLine
  );

  return {
    id: `pat_${crypto.randomBytes(6).toString('hex')}`,
    findingId: finding.id,
    filePath: finding.location.filePath,
    originalCode: originalLine,
    patchedCode: patchedLine,
    unifiedDiff: buildUnifiedDiff(
      finding.location.filePath,
      finding.location.startLine,
      originalLine,
      patchedLine
    ),
    explanation,
    validated: remaining.length === 0,
    validationNotes:
      remaining.length === 0
        ? 'Deterministic patch verified by re-running Sentinel security rules. Run your test suite before committing.'
        : 'Manual review required: verify patched behavior.',
    status: 'proposed',
    createdAt: now,
  };
}
