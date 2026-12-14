import path from 'node:path';
import type { SecurityFinding, Severity } from '@sentinel/types';
import { computeFingerprint, extractSnippet } from './sast.js';

interface ConfigRule {
  id: string;
  title: string;
  fileMatch: (filePath: string) => boolean;
  pattern: RegExp;
  severity: Severity;
  cweId: string;
  description: string;
  impact: string;
  remediation: string;
}

const CONFIG_RULES: ConfigRule[] = [
  {
    id: 'SNTL-CFG-DOCKER-001',
    title: 'Container Image Uses Unpinned :latest Tag',
    fileMatch: (f) => path.basename(f).toLowerCase().startsWith('dockerfile'),
    pattern: /^\s*FROM\s+[^\s:@]+(?::latest)?\s*(?:AS\s+\S+)?$/i,
    severity: 'low',
    cweId: 'CWE-829',
    description: 'The Dockerfile base image does not pin an immutable digest or specific version tag.',
    impact: 'Unexpected upstream image changes can introduce breaking changes or supply-chain compromises into builds.',
    remediation: 'Pin base images to a specific version tag and SHA-256 digest (e.g., `node:22.11-alpine@sha256:...`).',
  },
  {
    id: 'SNTL-CFG-DOCKER-002',
    title: 'Container Running as Root User',
    fileMatch: (f) => path.basename(f).toLowerCase().startsWith('dockerfile'),
    pattern: /^\s*USER\s+(?:root|0)\b/i,
    severity: 'medium',
    cweId: 'CWE-250',
    description: 'The Dockerfile explicitly configures the container to run as the root user.',
    impact: 'If an attacker achieves code execution inside the container, root privileges increase container escape risk.',
    remediation: 'Create and switch to a non-root user (`USER node` or `USER 10001`).',
  },
  {
    id: 'SNTL-CFG-K8S-001',
    title: 'Kubernetes Container Configured with Privileged Mode',
    fileMatch: (f) => /\.(ya?ml)$/i.test(f),
    pattern: /^\s*privileged\s*:\s*true\b/i,
    severity: 'critical',
    cweId: 'CWE-250',
    description: 'A Kubernetes pod or container securityContext grants `privileged: true`.',
    impact: 'Privileged containers share nearly full host kernel capabilities, enabling trivial host takeover.',
    remediation: 'Set `privileged: false`, `allowPrivilegeEscalation: false`, and drop unnecessary Linux capabilities.',
  },
  {
    id: 'SNTL-CFG-K8S-002',
    title: 'Kubernetes Host Network or Host PID Enabled',
    fileMatch: (f) => /\.(ya?ml)$/i.test(f),
    pattern: /^\s*(?:hostNetwork|hostPID|hostIPC)\s*:\s*true\b/i,
    severity: 'high',
    cweId: 'CWE-668',
    description: 'A Kubernetes workload shares the host network, PID, or IPC namespace.',
    impact: 'Compromised workloads can sniff host traffic or inspect host processes.',
    remediation: 'Disable `hostNetwork`, `hostPID`, and `hostIPC` unless strictly required by a cluster daemon.',
  },
  {
    id: 'SNTL-CFG-GHA-001',
    title: 'GitHub Actions Workflow Uses Dangerous pull_request_target Trigger',
    fileMatch: (f) => f.replace(/\\/g, '/').includes('.github/workflows/') && /\.ya?ml$/i.test(f),
    pattern: /\bpull_request_target\b/,
    severity: 'high',
    cweId: 'CWE-829',
    description:
      'The workflow triggers on `pull_request_target`, which executes with write repository tokens and access to repository secrets even for fork PRs.',
    impact:
      'If the workflow checks out and executes code from the untrusted PR head, attackers can exfiltrate CI secrets or push malicious commits.',
    remediation:
      'Use `pull_request` instead, or ensure untrusted fork code is never checked out or executed under `pull_request_target`.',
  },
  {
    id: 'SNTL-CFG-ENV-001',
    title: 'Debug Mode Enabled in Environment Configuration',
    fileMatch: (f) => path.basename(f).toLowerCase().startsWith('.env') || /\.(ya?ml|json|toml)$/i.test(f),
    pattern: /^\s*(?:DEBUG|APP_DEBUG|FLASK_DEBUG)\s*[:=]\s*(?:true|1|['"]true['"])/i,
    severity: 'medium',
    cweId: 'CWE-489',
    description: 'Application debug mode is enabled in configuration.',
    impact: 'Debug mode exposes stack traces, internal environment details, or interactive debuggers in production.',
    remediation: 'Disable debug mode in production configurations (`DEBUG=false`).',
  },
  {
    id: 'SNTL-CFG-TF-001',
    title: 'Cloud Security Group Open to 0.0.0.0/0',
    fileMatch: (f) => f.toLowerCase().endsWith('.tf'),
    pattern: /cidr_blocks\s*=\s*\[\s*"0\.0\.0\.0\/0"\s*\]/,
    severity: 'high',
    cweId: 'CWE-284',
    description: 'A Terraform firewall or security group rule allows unrestricted ingress from `0.0.0.0/0`.',
    impact: 'Exposes internal administrative ports or services directly to the public internet.',
    remediation: 'Restrict `cidr_blocks` to known VPN, office, or internal VPC CIDR ranges.',
  },
];

export function runConfigScanOnFile(filePath: string, content: string): SecurityFinding[] {
  const applicable = CONFIG_RULES.filter((r) => r.fileMatch(filePath));
  if (applicable.length === 0) return [];

  const lines = content.split(/\r?\n/);
  const findings: SecurityFinding[] = [];
  const now = new Date().toISOString();

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.trim().startsWith('#')) continue;

    for (const rule of applicable) {
      if (!rule.pattern.test(line)) continue;
      const lineNumber = i + 1;
      const fingerprint = computeFingerprint([rule.id, filePath, String(lineNumber), line.trim()]);
      const id = `fnd_${fingerprint}`;

      findings.push({
        id,
        ruleId: rule.id,
        title: rule.title,
        severity: rule.severity,
        confidence: 'high',
        category: 'config',
        status: 'open',
        cweId: rule.cweId,
        owaspCategory: 'A05:2021 Security Misconfiguration',
        location: {
          filePath,
          startLine: lineNumber,
          endLine: lineNumber,
          snippet: extractSnippet(lines, i, 2),
        },
        description: rule.description,
        evidence: line.trim().slice(0, 240),
        impact: rule.impact,
        remediation: rule.remediation,
        fingerprint,
        source: 'deterministic',
        createdAt: now,
        updatedAt: now,
      });
    }
  }

  return findings;
}
