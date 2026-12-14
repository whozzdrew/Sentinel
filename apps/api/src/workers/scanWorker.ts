import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import { promisify } from 'node:util';
import { scanDirectory } from '@sentinel/scanner';
import type { RepositoryRulesConfig, ScanLogEntry, SeverityCounts } from '@sentinel/types';
import { generateId } from '../security/crypto.js';

const execFileAsync = promisify(execFile);

export class ScanWorker {
  private readonly controllers = new Map<string, AbortController>();

  constructor(private readonly db: DatabaseSync) {}

  cancelScan(scanId: string): boolean {
    const ctrl = this.controllers.get(scanId);
    if (!ctrl) return false;
    ctrl.abort();
    return true;
  }

  async enqueueDirectoryOrRepoScan(params: {
    scanId: string;
    organizationId: string;
    repositoryId?: string;
    localPath?: string;
    cloneUrl?: string;
    branch?: string;
    rules?: Partial<RepositoryRulesConfig>;
  }): Promise<void> {
    const controller = new AbortController();
    this.controllers.set(params.scanId, controller);

    const logs: ScanLogEntry[] = [];
    const appendLog = (entry: ScanLogEntry) => {
      logs.push(entry);
      this.db
        .prepare('UPDATE scans SET logs = ? WHERE id = ?')
        .run(JSON.stringify(logs), params.scanId);
    };

    const updateProgress = (progress: number, filesScanned: number) => {
      this.db
        .prepare('UPDATE scans SET progress = ?, files_scanned = ? WHERE id = ?')
        .run(progress, filesScanned, params.scanId);
    };

    let tempCloneDir: string | null = null;
    try {
      this.db
        .prepare("UPDATE scans SET status = 'running', progress = 5 WHERE id = ?")
        .run(params.scanId);

      let targetDir = params.localPath;

      if (!targetDir && params.cloneUrl) {
        tempCloneDir = await fs.mkdtemp(path.join(os.tmpdir(), 'sentinel-scan-'));
        appendLog({
          timestamp: new Date().toISOString(),
          level: 'info',
          stage: 'clone',
          message: `Cloning repository in isolated temporary workspace (shallow, no hooks)...`,
        });
        await execFileAsync(
          'git',
          [
            'clone',
            '--depth',
            '1',
            '--config',
            'core.hooksPath=/dev/null',
            ...(params.branch ? ['--branch', params.branch] : []),
            params.cloneUrl,
            tempCloneDir,
          ],
          { timeout: 60000 }
        );
        targetDir = tempCloneDir;
      }

      if (!targetDir) {
        throw new Error('No localPath or cloneUrl configured for this repository.');
      }

      const result = await scanDirectory({
        rootDir: targetDir,
        rules: params.rules,
        signal: controller.signal,
        onProgress: (pct, scanned) => updateProgress(Math.max(10, pct), scanned),
        onLog: appendLog,
      });

      const insertFinding = this.db.prepare(`
        INSERT OR REPLACE INTO findings (
          id, organization_id, scan_id, repository_id, review_id,
          rule_id, title, severity, confidence, category, status,
          dismiss_reason, cwe_id, owasp_category, cve_id,
          package_name, package_version, fixed_version,
          location, description, evidence, impact, remediation,
          suggested_patch, fingerprint, source, created_at, updated_at
        ) VALUES (
          ?, ?, ?, ?, NULL,
          ?, ?, ?, ?, ?, 'open',
          NULL, ?, ?, ?,
          ?, ?, ?,
          ?, ?, ?, ?, ?,
          ?, ?, ?, ?, ?
        )
      `);

      for (const f of result.findings) {
        const scopedId = generateId('fnd');
        insertFinding.run(
          scopedId,
          params.organizationId,
          params.scanId,
          params.repositoryId ?? null,
          f.ruleId,
          f.title,
          f.severity,
          f.confidence,
          f.category,
          f.cweId ?? null,
          f.owaspCategory ?? null,
          f.cveId ?? null,
          f.packageName ?? null,
          f.packageVersion ?? null,
          f.fixedVersion ?? null,
          JSON.stringify(f.location),
          f.description,
          f.evidence,
          f.impact,
          f.remediation,
          f.suggestedPatch ? JSON.stringify({ ...f.suggestedPatch, findingId: scopedId }) : null,
          f.fingerprint,
          f.source,
          f.createdAt,
          f.updatedAt
        );
      }

      const completedAt = new Date().toISOString();
      this.db
        .prepare(
          `UPDATE scans
           SET status = 'completed', progress = 100, files_scanned = ?, summary = ?, logs = ?, completed_at = ?
           WHERE id = ?`
        )
        .run(
          result.filesScanned,
          JSON.stringify(result.summary),
          JSON.stringify(logs),
          completedAt,
          params.scanId
        );

      if (params.repositoryId) {
        this.db
          .prepare(
            `UPDATE repositories
             SET last_scan_id = ?, last_scan_at = ?, last_scan_summary = ?, updated_at = ?
             WHERE id = ?`
          )
          .run(
            params.scanId,
            completedAt,
            JSON.stringify(result.summary),
            completedAt,
            params.repositoryId
          );
      }
    } catch (err) {
      const isCancelled = err instanceof Error && err.message === 'SCAN_CANCELLED';
      const emptySummary: SeverityCounts = {
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        info: 0,
        total: 0,
      };
      this.db
        .prepare(
          `UPDATE scans
           SET status = ?, error = ?, completed_at = ?, summary = COALESCE(summary, ?)
           WHERE id = ?`
        )
        .run(
          isCancelled ? 'cancelled' : 'failed',
          isCancelled ? 'Cancelled by user' : err instanceof Error ? err.message : String(err),
          new Date().toISOString(),
          JSON.stringify(emptySummary),
          params.scanId
        );
    } finally {
      this.controllers.delete(params.scanId);
      if (tempCloneDir) {
        await fs.rm(tempCloneDir, { recursive: true, force: true }).catch(() => {});
      }
    }
  }
}
