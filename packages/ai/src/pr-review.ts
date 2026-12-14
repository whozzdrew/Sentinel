import crypto from 'node:crypto';
import { scanFileContent } from '@sentinel/scanner';
import type {
  DiffHunk,
  DiffLine,
  InlineReviewComment,
  PullRequestFile,
  ReviewVerdict,
  SecurityFinding,
} from '@sentinel/types';
import { createAIProvider, type ProviderCredentials } from './providers.js';

export function parseUnifiedDiff(diffText: string): PullRequestFile[] {
  const files: PullRequestFile[] = [];
  const rawFiles = diffText.split(/^diff --git /m).filter((s) => s.trim().length > 0);

  for (const chunk of rawFiles) {
    const lines = chunk.split(/\r?\n/);
    const headerMatch = lines[0]?.match(/^a\/(.+?)\s+b\/(.+)$/);
    const filePath = headerMatch ? headerMatch[2] : 'unknown';

    let status: PullRequestFile['status'] = 'modified';
    if (chunk.includes('new file mode')) status = 'added';
    else if (chunk.includes('deleted file mode')) status = 'removed';
    else if (chunk.includes('rename from')) status = 'renamed';

    const hunks: DiffHunk[] = [];
    let currentHunk: DiffHunk | null = null;
    let oldLine = 0;
    let newLine = 0;
    let additions = 0;
    let deletions = 0;

    for (const line of lines.slice(1)) {
      const hunkMatch = line.match(/^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$/);
      if (hunkMatch) {
        oldLine = Number(hunkMatch[1]);
        newLine = Number(hunkMatch[3]);
        currentHunk = {
          header: line,
          oldStart: oldLine,
          oldLines: Number(hunkMatch[2] ?? 1),
          newStart: newLine,
          newLines: Number(hunkMatch[4] ?? 1),
          lines: [],
        };
        hunks.push(currentHunk);
        continue;
      }

      if (!currentHunk) continue;
      if (line.startsWith('+++') || line.startsWith('---')) continue;

      if (line.startsWith('+')) {
        const diffLine: DiffLine = {
          type: 'addition',
          newLineNumber: newLine++,
          content: line.slice(1),
        };
        currentHunk.lines.push(diffLine);
        additions++;
      } else if (line.startsWith('-')) {
        const diffLine: DiffLine = {
          type: 'deletion',
          oldLineNumber: oldLine++,
          content: line.slice(1),
        };
        currentHunk.lines.push(diffLine);
        deletions++;
      } else if (line.startsWith(' ')) {
        const diffLine: DiffLine = {
          type: 'context',
          oldLineNumber: oldLine++,
          newLineNumber: newLine++,
          content: line.slice(1),
        };
        currentHunk.lines.push(diffLine);
      }
    }

    files.push({
      filePath,
      status,
      additions,
      deletions,
      hunks,
    });
  }

  return files;
}

export interface AnalyzePullRequestInput {
  prTitle: string;
  prDescription?: string;
  diffText: string;
  surroundingContext?: Record<string, string>;
  aiProvider?: ProviderCredentials;
}

export interface AnalyzePullRequestOutput {
  files: PullRequestFile[];
  findings: SecurityFinding[];
  inlineComments: InlineReviewComment[];
  verdict: ReviewVerdict;
  executiveSummary: string;
  securityAssessment: string;
  importantChanges: string[];
  riskScore: number;
  aiEnhanced: boolean;
}

export async function analyzePullRequest(
  input: AnalyzePullRequestInput
): Promise<AnalyzePullRequestOutput> {
  const files = parseUnifiedDiff(input.diffText);
  const findings: SecurityFinding[] = [];
  const seenFingerprints = new Set<string>();

  // 1. Deterministic security analysis across changed files & added lines
  for (const file of files) {
    if (file.status === 'removed') continue;

    // Reconstruct full file if surrounding context was provided, else scan added/context lines mapped to real line numbers
    const contextContent = input.surroundingContext?.[file.filePath];
    if (contextContent) {
      const addedLineNumbers = new Set<number>();
      for (const h of file.hunks) {
        for (const l of h.lines) {
          if (l.type === 'addition' && l.newLineNumber) {
            addedLineNumbers.add(l.newLineNumber);
          }
        }
      }
      const fileFindings = scanFileContent(file.filePath, contextContent);
      for (const f of fileFindings) {
        if (addedLineNumbers.size === 0 || addedLineNumbers.has(f.location.startLine)) {
          if (!seenFingerprints.has(f.fingerprint)) {
            seenFingerprints.add(f.fingerprint);
            findings.push(f);
          }
        }
      }
    } else {
      for (const hunk of file.hunks) {
        const addedLines = hunk.lines.filter((l) => l.type === 'addition');
        const synthetic = addedLines.map((l) => l.content).join('\n');
        const rawFindings = scanFileContent(file.filePath, synthetic);
        for (const f of rawFindings) {
          const mappedLine = addedLines[f.location.startLine - 1]?.newLineNumber ?? hunk.newStart;
          const adjusted: SecurityFinding = {
            ...f,
            location: {
              ...f.location,
              startLine: mappedLine,
              endLine: mappedLine,
            },
          };
          if (!seenFingerprints.has(adjusted.fingerprint)) {
            seenFingerprints.add(adjusted.fingerprint);
            findings.push(adjusted);
          }
        }
      }
    }
  }

  // 2. Optional AI Reasoning Pass (complements deterministic findings)
  let aiSummary: string | null = null;
  let aiEnhanced = false;
  if (input.aiProvider) {
    try {
      const client = createAIProvider(input.aiProvider);
      const compactDiff = input.diffText.slice(0, 12000);
      const detList = findings
        .map((f) => `- [${f.severity.toUpperCase()}] ${f.title} (${f.location.filePath}:${f.location.startLine})`)
        .join('\n');

      const resp = await client.complete([
        {
          role: 'system',
          content:
            'You are Sentinel, a senior application security engineer reviewing a pull request. Analyze the diff and static findings for security flaws (auth bypass, IDOR, injection, SSRF, crypto, secrets, race conditions). Never claim code is completely secure. Return concise JSON with keys: "executiveSummary" (string), "securityAssessment" (string), "importantChanges" (string[]).',
        },
        {
          role: 'user',
          content: `PR Title: ${input.prTitle}\nDescription: ${input.prDescription ?? 'None'}\n\nStatic Findings:\n${detList || 'None detected by deterministic rules.'}\n\nDiff:\n${compactDiff}`,
        },
      ]);

      const jsonMatch = resp.content.match(/\{[\s\S]*\}/);
      if (jsonMatch) {
        const parsed = JSON.parse(jsonMatch[0]) as {
          executiveSummary?: string;
          securityAssessment?: string;
          importantChanges?: string[];
        };
        if (parsed.executiveSummary) {
          aiSummary = parsed.executiveSummary;
          aiEnhanced = true;
        }
      }
    } catch {
      // Deterministic review still succeeds cleanly if AI provider is unreachable
    }
  }

  // 3. Build inline comments
  const inlineComments: InlineReviewComment[] = findings.map((f) => ({
    id: `cmt_${crypto.createHash('sha256').update(f.id).digest('hex').slice(0, 12)}`,
    findingId: f.id,
    filePath: f.location.filePath,
    line: f.location.startLine,
    severity: f.severity,
    title: f.title,
    body: `${f.description}\n\n**Impact:** ${f.impact}\n\n**Remediation:** ${f.remediation}`,
    suggestedCode: f.suggestedPatch?.patchedCode,
    resolved: false,
    publishedToGitHub: false,
  }));

  // 4. Compute risk score and verdict
  const criticalCount = findings.filter((f) => f.severity === 'critical').length;
  const highCount = findings.filter((f) => f.severity === 'high').length;
  const mediumCount = findings.filter((f) => f.severity === 'medium').length;
  const lowCount = findings.filter((f) => f.severity === 'low').length;

  const riskScore = Math.min(100, criticalCount * 35 + highCount * 20 + mediumCount * 10 + lowCount * 4);

  let verdict: ReviewVerdict = 'no_significant_issues';
  if (criticalCount > 0 || highCount > 0) {
    verdict = 'changes_require_attention';
  } else if (mediumCount > 0 || lowCount > 0) {
    verdict = 'security_concerns';
  }

  const totalAdds = files.reduce((acc, f) => acc + f.additions, 0);
  const totalDels = files.reduce((acc, f) => acc + f.deletions, 0);

  const executiveSummary =
    aiSummary ??
    (findings.length === 0
      ? `Analyzed ${files.length} changed file(s) (+${totalAdds} / -${totalDels} lines). No significant security issues were detected by Sentinel's automated rules. Note that automated analysis cannot guarantee complete absence of business-logic or zero-day vulnerabilities.`
      : `Analyzed ${files.length} changed file(s) (+${totalAdds} / -${totalDels} lines) and identified ${findings.length} security finding(s) (${criticalCount} critical, ${highCount} high, ${mediumCount} medium, ${lowCount} low) requiring review before merge.`);

  const securityAssessment =
    verdict === 'changes_require_attention'
      ? 'Changes require attention: one or more critical or high-severity security issues were detected in the modified code.'
      : verdict === 'security_concerns'
        ? 'Security concerns identified: medium or low-severity issues should be reviewed and addressed.'
        : 'No significant security issues found in the analyzed diff. Standard peer review and testing remain recommended.';

  const importantChanges = files.map(
    (f) => `${f.filePath} (${f.status}: +${f.additions} / -${f.deletions})`
  );

  return {
    files,
    findings,
    inlineComments,
    verdict,
    executiveSummary,
    securityAssessment,
    importantChanges,
    riskScore,
    aiEnhanced,
  };
}
