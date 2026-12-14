import { describe, expect, it } from 'vitest';
import { scanFileContent } from '@sentinel/scanner';
import {
  analyzePullRequest,
  askSecurityAssistant,
  generateValidatedPatch,
  parseUnifiedDiff,
} from './index.js';

describe('@sentinel/ai', () => {
  const sampleDiff = `diff --git a/src/auth.ts b/src/auth.ts
index 1111111..2222222 100644
--- a/src/auth.ts
+++ b/src/auth.ts
@@ -1,4 +1,6 @@
 import crypto from 'node:crypto';
 export function hashToken(t: string) {
-  return crypto.createHash('sha256').update(t).digest('hex');
+  return crypto.createHash('md5').update(t).digest('hex');
 }
+export function lookup(db: any, email: string) {
+  return db.query(\`SELECT * FROM users WHERE email = \${email}\`);
+}
`;

  it('parses unified diffs and identifies security issues with inline comments', async () => {
    const files = parseUnifiedDiff(sampleDiff);
    expect(files.length).toBe(1);
    expect(files[0].filePath).toBe('src/auth.ts');

    const review = await analyzePullRequest({
      prTitle: 'Update auth token hashing and lookup',
      diffText: sampleDiff,
    });
    expect(review.verdict).toBe('changes_require_attention');
    expect(review.findings.length).toBeGreaterThanOrEqual(2);
    expect(review.inlineComments.length).toBe(review.findings.length);
  });

  it('generates and validates deterministic remediation patches', async () => {
    const content = `import crypto from 'node:crypto';\nconst h = crypto.createHash('md5').update('a').digest('hex');\n`;
    const findings = scanFileContent('src/hash.ts', content);
    expect(findings.length).toBe(1);

    const patch = await generateValidatedPatch({
      finding: findings[0],
      fileContent: content,
    });
    expect(patch.validated).toBe(true);
    expect(patch.patchedCode).toContain('sha256');
    expect(patch.unifiedDiff).toContain('-const h =');
  });

  it('answers security assistant queries grounded in real findings', async () => {
    const findings = scanFileContent('src/hash.ts', `crypto.createHash('md5')`);
    const reply = await askSecurityAssistant('Which problems should I prioritize?', [], {
      projectName: 'BillingService',
      findings,
    });
    expect(reply.content).toContain('BillingService');
    expect(reply.content).toContain('Weak Cryptographic Hash');
  });
});
