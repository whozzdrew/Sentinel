import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createDatabase } from './db/index.js';
import { createApp } from './server.js';

describe('@sentinel/api end-to-end', () => {
  let server: http.Server;
  let baseUrl: string;
  let tempRepoDir: string;

  beforeAll(async () => {
    const db = createDatabase(':memory:');
    const { app } = createApp(db);
    server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address();
    const port = typeof addr === 'object' && addr ? addr.port : 0;
    baseUrl = `http://127.0.0.1:${port}`;

    tempRepoDir = await fs.mkdtemp(path.join(os.tmpdir(), 'sentinel-test-repo-'));
    await fs.writeFile(
      path.join(tempRepoDir, 'auth.ts'),
      `import crypto from 'node:crypto';\nexport const h = crypto.createHash('md5').update('x').digest('hex');\nexport function q(db: any, id: string) { return db.query(\`SELECT * FROM users WHERE id = \${id}\`); }\n`
    );
    await fs.writeFile(
      path.join(tempRepoDir, 'package.json'),
      JSON.stringify({ name: 'sample', dependencies: { lodash: '4.17.15' } })
    );
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await fs.rm(tempRepoDir, { recursive: true, force: true });
  });

  it('registers user, connects repo, runs real scan, generates patch, reviews PR, and exports PDF', async () => {
    // 1. Register
    const reg = await fetch(`${baseUrl}/api/v1/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'engineer@acme.dev',
        password: 'StrongPassword123!',
        name: 'Alex Mercer',
        organizationName: 'Acme Security',
      }),
    });
    expect(reg.status).toBe(201);
    const { token } = (await reg.json()) as { token: string };
    const authHeaders = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${token}`,
    };

    // 2. Connect local repo
    const repoRes = await fetch(`${baseUrl}/api/v1/repositories`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        provider: 'local',
        fullName: 'acme/payments-api',
        localPath: tempRepoDir,
      }),
    });
    expect(repoRes.status).toBe(201);
    const { repository } = (await repoRes.json()) as { repository: { id: string } };

    // 3. Trigger real scan and wait for completion
    const scanStart = await fetch(`${baseUrl}/api/v1/repositories/${repository.id}/scan`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ type: 'full' }),
    });
    expect(scanStart.status).toBe(202);
    const { scan } = (await scanStart.json()) as { scan: { id: string } };

    let finalStatus = 'queued';
    for (let i = 0; i < 30; i++) {
      await new Promise((r) => setTimeout(r, 80));
      const check = await fetch(`${baseUrl}/api/v1/scans/${scan.id}`, { headers: authHeaders });
      const data = (await check.json()) as { scan: { status: string }; findings: Array<{ id: string; ruleId: string }> };
      finalStatus = data.scan.status;
      if (finalStatus === 'completed') {
        expect(data.findings.length).toBeGreaterThanOrEqual(3);
        // 4. Generate Sentinel Fix patch for MD5 finding
        const md5 = data.findings.find((f) => f.ruleId === 'SNTL-SAST-CRYPTO-001');
        expect(md5).toBeDefined();
        const fixRes = await fetch(`${baseUrl}/api/v1/findings/${md5!.id}/fix`, {
          method: 'POST',
          headers: authHeaders,
        });
        expect(fixRes.status).toBe(200);
        const { patch } = (await fixRes.json()) as { patch: { validated: boolean; patchedCode: string } };
        expect(patch.validated).toBe(true);
        expect(patch.patchedCode).toContain('sha256');
        break;
      }
    }
    expect(finalStatus).toBe('completed');

    // 5. Create PR Review
    const prRes = await fetch(`${baseUrl}/api/v1/reviews`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        repositoryId: repository.id,
        repositoryName: 'acme/payments-api',
        prNumber: 42,
        title: 'Add user profile renderer',
        diffText: `diff --git a/ui.ts b/ui.ts\n--- a/ui.ts\n+++ b/ui.ts\n@@ -1,1 +1,2 @@\n export function show(el: HTMLElement, html: string) {\n+  el.innerHTML = html;\n }\n`,
      }),
    });
    expect(prRes.status).toBe(201);
    const { review } = (await prRes.json()) as { review: { verdict: string; inlineComments: unknown[] } };
    expect(review.verdict).toBe('changes_require_attention');
    expect(review.inlineComments.length).toBeGreaterThan(0);

    // 6. Export real PDF report
    const pdfRes = await fetch(`${baseUrl}/api/v1/reports/export?format=pdf`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    expect(pdfRes.status).toBe(200);
    expect(pdfRes.headers.get('content-type')).toContain('application/pdf');
    const pdfBytes = Buffer.from(await pdfRes.arrayBuffer());
    expect(pdfBytes.subarray(0, 4).toString('ascii')).toBe('%PDF');
  });
});
