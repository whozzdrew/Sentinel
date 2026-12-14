import path from 'node:path';
import type { SecurityFinding, Severity } from '@sentinel/types';
import { computeFingerprint } from './sast.js';

export interface Advisory {
  cveId: string;
  ecosystem: 'npm' | 'pypi' | 'cargo' | 'go' | 'maven' | 'composer';
  packageName: string;
  vulnerableBelow: string;
  fixedVersion: string;
  severity: Severity;
  title: string;
  description: string;
  cweId: string;
}

/**
 * Curated advisory database for offline/local-first deterministic vulnerability scanning.
 * Can be complemented with live OSV.dev lookups when network access is explicitly enabled.
 */
export const ADVISORY_DATABASE: Advisory[] = [
  {
    cveId: 'CVE-2021-23337',
    ecosystem: 'npm',
    packageName: 'lodash',
    vulnerableBelow: '4.17.21',
    fixedVersion: '4.17.21',
    severity: 'high',
    title: 'Command Injection in lodash template()',
    description: 'Lodash versions prior to 4.17.21 are vulnerable to Command Injection via the template function.',
    cweId: 'CWE-78',
  },
  {
    cveId: 'CVE-2023-45857',
    ecosystem: 'npm',
    packageName: 'axios',
    vulnerableBelow: '1.6.0',
    fixedVersion: '1.6.0',
    severity: 'medium',
    title: 'Cross-Site Request Forgery Token Exposure in axios',
    description: 'Axios before 1.6.0 inadvertently reveals the confidential XSRF-TOKEN stored in cookies to third-party hosts.',
    cweId: 'CWE-352',
  },
  {
    cveId: 'CVE-2024-29041',
    ecosystem: 'npm',
    packageName: 'express',
    vulnerableBelow: '4.19.2',
    fixedVersion: '4.19.2',
    severity: 'medium',
    title: 'Open Redirect in Express response.redirect()',
    description: 'Express versions prior to 4.19.2 can perform open redirects when untrusted URLs are passed to res.redirect.',
    cweId: 'CWE-601',
  },
  {
    cveId: 'CVE-2022-23529',
    ecosystem: 'npm',
    packageName: 'jsonwebtoken',
    vulnerableBelow: '9.0.0',
    fixedVersion: '9.0.0',
    severity: 'high',
    title: 'Insecure Key Handling in jsonwebtoken.verify()',
    description: 'Versions of jsonwebtoken <= 8.5.1 may allow arbitrary file write or RCE if a malicious secretOrPublicKey object is passed.',
    cweId: 'CWE-20',
  },
  {
    cveId: 'CVE-2024-37890',
    ecosystem: 'npm',
    packageName: 'ws',
    vulnerableBelow: '8.17.1',
    fixedVersion: '8.17.1',
    severity: 'high',
    title: 'Denial of Service in ws WebSocket Server',
    description: 'A request with many HTTP headers can crash a ws server when maxHeadersCount is exceeded.',
    cweId: 'CWE-476',
  },
  {
    cveId: 'CVE-2023-32681',
    ecosystem: 'pypi',
    packageName: 'requests',
    vulnerableBelow: '2.31.0',
    fixedVersion: '2.31.0',
    severity: 'medium',
    title: 'Proxy-Authorization Header Leak in Python requests',
    description: 'Requests prior to 2.31.0 leaks Proxy-Authorization headers to destination servers during redirects.',
    cweId: 'CWE-200',
  },
  {
    cveId: 'CVE-2024-39689',
    ecosystem: 'pypi',
    packageName: 'django',
    vulnerableBelow: '4.2.14',
    fixedVersion: '4.2.14',
    severity: 'high',
    title: 'Security Vulnerabilities in Outdated Django Release',
    description: 'Outdated Django releases contain multiple patched security advisories including DoS and XSS fixes.',
    cweId: 'CWE-400',
  },
  {
    cveId: 'CVE-2023-30861',
    ecosystem: 'pypi',
    packageName: 'flask',
    vulnerableBelow: '2.3.2',
    fixedVersion: '2.3.2',
    severity: 'high',
    title: 'Possible Disclosure of Permanent Session Cookie in Flask',
    description: 'Flask prior to 2.3.2 can omit Vary: Cookie headers, allowing caching proxies to expose session cookies.',
    cweId: 'CWE-539',
  },
  {
    cveId: 'CVE-2020-14343',
    ecosystem: 'pypi',
    packageName: 'pyyaml',
    vulnerableBelow: '5.4',
    fixedVersion: '5.4',
    severity: 'critical',
    title: 'Arbitrary Code Execution in PyYAML full_load',
    description: 'PyYAML before 5.4 is vulnerable to arbitrary code execution when processing untrusted YAML input.',
    cweId: 'CWE-502',
  },
  {
    cveId: 'CVE-2023-44487',
    ecosystem: 'go',
    packageName: 'golang.org/x/net',
    vulnerableBelow: '0.17.0',
    fixedVersion: '0.17.0',
    severity: 'high',
    title: 'HTTP/2 Rapid Reset Denial of Service in golang.org/x/net',
    description: 'The HTTP/2 protocol implementation allows rapid stream cancellation causing resource exhaustion.',
    cweId: 'CWE-400',
  },
  {
    cveId: 'CVE-2021-44228',
    ecosystem: 'maven',
    packageName: 'log4j-core',
    vulnerableBelow: '2.17.1',
    fixedVersion: '2.17.1',
    severity: 'critical',
    title: 'Log4Shell Remote Code Execution (JNDI Injection)',
    description: 'Apache Log4j2 JNDI features do not protect against attacker-controlled LDAP and other JNDI endpoints.',
    cweId: 'CWE-502',
  },
];

function parseVersion(raw: string): number[] | null {
  const cleaned = raw.replace(/^[~^=<>v\s]+/, '').split(/[-+]/)[0];
  const parts = cleaned.split('.').map((p) => Number.parseInt(p, 10));
  if (parts.length === 0 || parts.some((n) => Number.isNaN(n))) return null;
  while (parts.length < 3) parts.push(0);
  return parts.slice(0, 3);
}

export function isVersionLessThan(current: string, target: string): boolean {
  const a = parseVersion(current);
  const b = parseVersion(target);
  if (!a || !b) return false;
  for (let i = 0; i < 3; i++) {
    if (a[i] < b[i]) return true;
    if (a[i] > b[i]) return false;
  }
  return false;
}

interface ParsedDep {
  name: string;
  version: string;
  line: number;
  ecosystem: Advisory['ecosystem'];
}

function parseManifest(filePath: string, content: string): ParsedDep[] {
  const base = path.basename(filePath).toLowerCase();
  const deps: ParsedDep[] = [];
  const lines = content.split(/\r?\n/);

  if (base === 'package.json') {
    try {
      const pkg = JSON.parse(content) as {
        dependencies?: Record<string, string>;
        devDependencies?: Record<string, string>;
      };
      const all = { ...(pkg.dependencies ?? {}), ...(pkg.devDependencies ?? {}) };
      for (const [name, version] of Object.entries(all)) {
        const lineIdx = lines.findIndex((l) => l.includes(`"${name}"`));
        deps.push({
          name,
          version,
          line: lineIdx >= 0 ? lineIdx + 1 : 1,
          ecosystem: 'npm',
        });
      }
    } catch {
      // Invalid JSON manifest; skip gracefully
    }
  } else if (base === 'requirements.txt') {
    lines.forEach((line, idx) => {
      const m = line.trim().match(/^([A-Za-z0-9_.-]+)\s*(?:==|<=|>=|~=)\s*([0-9][0-9A-Za-z.-]*)/);
      if (m) {
        deps.push({
          name: m[1].toLowerCase(),
          version: m[2],
          line: idx + 1,
          ecosystem: 'pypi',
        });
      }
    });
  } else if (base === 'go.mod') {
    lines.forEach((line, idx) => {
      const m = line.trim().match(/^([A-Za-z0-9._/-]+)\s+v([0-9]+\.[0-9]+\.[0-9]+)/);
      if (m) {
        deps.push({
          name: m[1],
          version: m[2],
          line: idx + 1,
          ecosystem: 'go',
        });
      }
    });
  } else if (base === 'cargo.toml') {
    lines.forEach((line, idx) => {
      const m = line.trim().match(/^([A-Za-z0-9_-]+)\s*=\s*["']([^"']+)["']/);
      if (m && m[1] !== 'version' && m[1] !== 'edition') {
        deps.push({
          name: m[1],
          version: m[2],
          line: idx + 1,
          ecosystem: 'cargo',
        });
      }
    });
  } else if (base === 'pom.xml') {
    const depBlocks = content.matchAll(
      /<artifactId>([^<]+)<\/artifactId>\s*<version>([^<]+)<\/version>/g
    );
    for (const m of depBlocks) {
      const lineIdx = lines.findIndex((l) => l.includes(m[1]));
      deps.push({
        name: m[1].trim(),
        version: m[2].trim(),
        line: lineIdx >= 0 ? lineIdx + 1 : 1,
        ecosystem: 'maven',
      });
    }
  }

  return deps;
}

export function runDependencyScanOnFile(filePath: string, content: string): SecurityFinding[] {
  const deps = parseManifest(filePath, content);
  if (deps.length === 0) return [];

  const findings: SecurityFinding[] = [];
  const now = new Date().toISOString();

  for (const dep of deps) {
    const matchingAdvisories = ADVISORY_DATABASE.filter(
      (adv) =>
        adv.ecosystem === dep.ecosystem &&
        adv.packageName.toLowerCase() === dep.name.toLowerCase() &&
        isVersionLessThan(dep.version, adv.vulnerableBelow)
    );

    for (const adv of matchingAdvisories) {
      const fingerprint = computeFingerprint([
        adv.cveId,
        filePath,
        dep.name,
        dep.version,
      ]);
      const id = `fnd_${fingerprint}`;

      findings.push({
        id,
        ruleId: adv.cveId,
        title: `${adv.title} (${dep.name}@${dep.version})`,
        severity: adv.severity,
        confidence: 'confirmed',
        category: 'dependency',
        status: 'open',
        cweId: adv.cweId,
        owaspCategory: 'A06:2021 Vulnerable and Outdated Components',
        cveId: adv.cveId,
        packageName: dep.name,
        packageVersion: dep.version,
        fixedVersion: adv.fixedVersion,
        location: {
          filePath,
          startLine: dep.line,
          endLine: dep.line,
          snippet: `${dep.line} | "${dep.name}": "${dep.version}"`,
        },
        description: adv.description,
        evidence: `${dep.name} version ${dep.version} is below patched version ${adv.fixedVersion} (${adv.cveId}).`,
        impact: `Known vulnerability ${adv.cveId} affects this dependency version and may be exploitable depending on usage.`,
        remediation: `Upgrade ${dep.name} to version ${adv.fixedVersion} or later and regenerate lockfiles.`,
        fingerprint,
        source: 'deterministic',
        createdAt: now,
        updatedAt: now,
      });
    }
  }

  return findings;
}
