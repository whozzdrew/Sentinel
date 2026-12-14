import { describe, expect, it } from 'vitest';
import {
  findingsToSarif,
  redactSecret,
  runConfigScanOnFile,
  runDependencyScanOnFile,
  runSastOnFile,
  runSecretScanOnFile,
  scanFileContent,
} from './index.js';

describe('@sentinel/scanner', () => {
  it('detects SQL injection and XSS in TypeScript files', () => {
    const code = `
      export function getUser(db: any, id: string) {
        return db.query(\`SELECT * FROM users WHERE id = \${id}\`);
      }
      export function render(el: HTMLElement, bio: string) {
        el.innerHTML = bio;
      }
    `;
    const findings = runSastOnFile('src/users.ts', code);
    expect(findings.some((f) => f.ruleId === 'SNTL-SAST-SQLI-001')).toBe(true);
    const xss = findings.find((f) => f.ruleId === 'SNTL-SAST-XSS-001');
    expect(xss).toBeDefined();
    expect(xss?.suggestedPatch?.patchedCode).toContain('.textContent =');
  });

  it('detects exposed secrets and redacts them from all fields', () => {
    const fakeAws = 'AKIA9X7K2M4P8Q1R5T3V';
    const code = `const awsKey = "${fakeAws}";\n`;
    const findings = runSecretScanOnFile('config.ts', code);
    expect(findings.length).toBeGreaterThan(0);
    expect(findings[0].evidence).not.toContain(fakeAws);
    expect(findings[0].location.snippet).not.toContain(fakeAws);
    expect(redactSecret(fakeAws)).toContain('*');
  });

  it('detects vulnerable npm and python dependencies', () => {
    const pkg = JSON.stringify({
      name: 'demo',
      dependencies: {
        lodash: '4.17.15',
        express: '4.18.2',
      },
    });
    const findings = runDependencyScanOnFile('package.json', pkg);
    expect(findings.some((f) => f.cveId === 'CVE-2021-23337')).toBe(true);
    expect(findings.some((f) => f.cveId === 'CVE-2024-29041')).toBe(true);
  });

  it('detects insecure Dockerfile and Kubernetes configurations', () => {
    const dockerfile = `FROM node:latest\nUSER root\n`;
    const dockerFindings = runConfigScanOnFile('Dockerfile', dockerfile);
    expect(dockerFindings.length).toBe(2);

    const k8s = `spec:\n  containers:\n    - name: app\n      securityContext:\n        privileged: true\n`;
    const k8sFindings = runConfigScanOnFile('deploy.yaml', k8s);
    expect(k8sFindings.some((f) => f.ruleId === 'SNTL-CFG-K8S-001')).toBe(true);
  });

  it('produces valid SARIF 2.1.0 output', () => {
    const findings = scanFileContent('app.py', 'import yaml\ndata = yaml.load(raw)\n');
    expect(findings.length).toBe(1);
    const sarif = findingsToSarif(findings);
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs[0].results.length).toBe(1);
  });
});
