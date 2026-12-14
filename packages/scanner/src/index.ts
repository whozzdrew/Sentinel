import fs from 'node:fs/promises';
import path from 'node:path';
import type {
  RepositoryRulesConfig,
  ScanLogEntry,
  SecurityFinding,
  SeverityCounts,
} from '@sentinel/types';
import { runConfigScanOnFile } from './config.js';
import { runDependencyScanOnFile } from './dependencies.js';
import { runSastOnFile } from './sast.js';
import { runSecretScanOnFile } from './secrets.js';

export * from './sast.js';
export * from './secrets.js';
export * from './dependencies.js';
export * from './config.js';
export * from './web.js';

const DEFAULT_IGNORED_DIRS = new Set([
  '.git',
  'node_modules',
  'dist',
  'build',
  'target',
  '.next',
  '.turbo',
  'coverage',
  '__pycache__',
  '.venv',
  'venv',
  'vendor',
]);

const MAX_FILE_BYTES = 1024 * 1024; // 1 MB safety cap per source file

export interface ScanDirectoryOptions {
  rootDir: string;
  rules?: Partial<RepositoryRulesConfig>;
  signal?: AbortSignal;
  onProgress?: (progress: number, filesScanned: number, totalFiles: number) => void;
  onLog?: (entry: ScanLogEntry) => void;
}

export interface ScanDirectoryResult {
  filesScanned: number;
  findings: SecurityFinding[];
  summary: SeverityCounts;
  logs: ScanLogEntry[];
}

export function summarizeFindings(findings: SecurityFinding[]): SeverityCounts {
  const counts: SeverityCounts = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
    total: findings.length,
  };
  for (const f of findings) {
    counts[f.severity]++;
  }
  return counts;
}

async function collectFiles(
  rootDir: string,
  currentDir: string,
  ignoredPaths: string[],
  out: string[]
): Promise<void> {
  const entries = await fs.readdir(currentDir, { withFileTypes: true });
  for (const entry of entries) {
    if (entry.isSymbolicLink()) continue; // Safe file handling: never follow untrusted symlinks
    const fullPath = path.join(currentDir, entry.name);
    const relPath = path.relative(rootDir, fullPath).replace(/\\/g, '/');

    if (entry.isDirectory()) {
      if (DEFAULT_IGNORED_DIRS.has(entry.name)) continue;
      if (ignoredPaths.some((p) => relPath.startsWith(p))) continue;
      await collectFiles(rootDir, fullPath, ignoredPaths, out);
    } else if (entry.isFile()) {
      if (ignoredPaths.some((p) => relPath.startsWith(p))) continue;
      out.push(fullPath);
    }
  }
}

export function scanFileContent(
  filePath: string,
  content: string,
  rules?: Partial<RepositoryRulesConfig>
): SecurityFinding[] {
  const enableSast = rules?.enableSast ?? true;
  const enableSecrets = rules?.enableSecrets ?? true;
  const enableDependencies = rules?.enableDependencies ?? true;
  const enableConfig = rules?.enableConfig ?? true;

  const findings: SecurityFinding[] = [];
  if (enableSast) findings.push(...runSastOnFile(filePath, content));
  if (enableSecrets) findings.push(...runSecretScanOnFile(filePath, content));
  if (enableDependencies) findings.push(...runDependencyScanOnFile(filePath, content));
  if (enableConfig) findings.push(...runConfigScanOnFile(filePath, content));

  // Deduplicate by fingerprint
  const seen = new Set<string>();
  return findings.filter((f) => {
    if (seen.has(f.fingerprint)) return false;
    seen.add(f.fingerprint);
    return true;
  });
}

export async function scanDirectory(
  options: ScanDirectoryOptions
): Promise<ScanDirectoryResult> {
  const logs: ScanLogEntry[] = [];
  const log = (level: ScanLogEntry['level'], stage: string, message: string) => {
    const entry: ScanLogEntry = {
      timestamp: new Date().toISOString(),
      level,
      stage,
      message,
    };
    logs.push(entry);
    options.onLog?.(entry);
  };

  log('info', 'init', `Starting Sentinel security scan on ${options.rootDir}`);

  const files: string[] = [];
  await collectFiles(
    options.rootDir,
    options.rootDir,
    options.rules?.ignoredPaths ?? [],
    files
  );

  log('info', 'discovery', `Discovered ${files.length} candidate files for analysis.`);

  const allFindings: SecurityFinding[] = [];
  const seenFingerprints = new Set<string>();
  let scanned = 0;

  for (const fullPath of files) {
    if (options.signal?.aborted) {
      log('warn', 'cancelled', 'Scan was cancelled by user.');
      throw new Error('SCAN_CANCELLED');
    }

    const relPath = path.relative(options.rootDir, fullPath).replace(/\\/g, '/');
    try {
      const stat = await fs.stat(fullPath);
      if (stat.size > MAX_FILE_BYTES || stat.size === 0) {
        scanned++;
        continue;
      }

      const buf = await fs.readFile(fullPath);
      // Skip binary files (null byte heuristic)
      if (buf.includes(0)) {
        scanned++;
        continue;
      }

      const content = buf.toString('utf8');
      const fileFindings = scanFileContent(relPath, content, options.rules);
      for (const f of fileFindings) {
        if (!seenFingerprints.has(f.fingerprint)) {
          seenFingerprints.add(f.fingerprint);
          allFindings.push(f);
        }
      }
    } catch (err) {
      log(
        'warn',
        'read',
        `Skipped ${relPath}: ${err instanceof Error ? err.message : String(err)}`
      );
    }

    scanned++;
    const pct = files.length === 0 ? 100 : Math.round((scanned / files.length) * 100);
    options.onProgress?.(pct, scanned, files.length);
  }

  const summary = summarizeFindings(allFindings);
  log(
    'info',
    'complete',
    `Completed scanning ${scanned} files. Findings: ${summary.total} (Critical: ${summary.critical}, High: ${summary.high}, Medium: ${summary.medium}, Low: ${summary.low}).`
  );

  return {
    filesScanned: scanned,
    findings: allFindings,
    summary,
    logs,
  };
}

export function findingsToSarif(findings: SecurityFinding[], toolVersion = '1.0.0') {
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'Sentinel Security Engine',
            version: toolVersion,
            informationUri: 'https://sentinel.security',
          },
        },
        results: findings.map((f) => ({
          ruleId: f.ruleId,
          level:
            f.severity === 'critical' || f.severity === 'high'
              ? 'error'
              : f.severity === 'medium'
                ? 'warning'
                : 'note',
          message: { text: `${f.title}: ${f.description}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.location.filePath },
                region: {
                  startLine: f.location.startLine,
                  endLine: f.location.endLine,
                },
              },
            },
          ],
        })),
      },
    ],
  };
}
