import crypto from 'node:crypto';
import fsSync from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import {
  analyzePullRequest,
  askSecurityAssistant,
  generateValidatedPatch,
  type ProviderCredentials,
} from '@sentinel/ai';
import {
  findingsToSarif,
  runAuthorizedWebAssessment,
  summarizeFindings,
  verifyDomainOwnership,
} from '@sentinel/scanner';
import {
  PLAN_LIMITS,
  type OrganizationRole,
  type OverviewMetrics,
  type PlanTier,
  type PullRequestReview,
  type Repository,
  type RepositoryRulesConfig,
  type SecurityFinding,
  type SecurityScan,
  type SeverityCounts,
  type SuggestedPatch,
  type WebAssessmentTarget,
} from '@sentinel/types';
import cors from 'cors';
import express, { type Express } from 'express';
import rateLimit from 'express-rate-limit';
import helmet from 'helmet';
import { z } from 'zod';
import { createAuthMiddleware, recordAuditLog, requireRole } from './middleware/auth.js';
import {
  decryptSecret,
  encryptSecret,
  generateId,
  hashPassword,
  signJwt,
  verifyGitHubWebhookSignature,
  verifyPassword,
} from './security/crypto.js';
import {
  exchangeGitHubCode,
  fetchGitHubPullRequestDiff,
  fetchGitHubRepos,
  getGitHubConfig,
  publishGitHubReview,
} from './services/github.js';
import { generateSecurityReportPdf } from './services/pdfReport.js';
import { ScanWorker } from './workers/scanWorker.js';

const DEFAULT_RULES: RepositoryRulesConfig = {
  enableSast: true,
  enableSecrets: true,
  enableDependencies: true,
  enableConfig: true,
  enableAiReview: true,
  failOnSeverity: 'high',
  ignoredPaths: [],
};

function mapFindingRow(r: Record<string, unknown>): SecurityFinding {
  return {
    id: String(r.id),
    scanId: r.scan_id ? String(r.scan_id) : undefined,
    repositoryId: r.repository_id ? String(r.repository_id) : undefined,
    reviewId: r.review_id ? String(r.review_id) : undefined,
    ruleId: String(r.rule_id),
    title: String(r.title),
    severity: r.severity as SecurityFinding['severity'],
    confidence: r.confidence as SecurityFinding['confidence'],
    category: r.category as SecurityFinding['category'],
    status: r.status as SecurityFinding['status'],
    dismissReason: r.dismiss_reason ? String(r.dismiss_reason) : undefined,
    cweId: r.cwe_id ? String(r.cwe_id) : undefined,
    owaspCategory: r.owasp_category ? String(r.owasp_category) : undefined,
    cveId: r.cve_id ? String(r.cve_id) : undefined,
    packageName: r.package_name ? String(r.package_name) : undefined,
    packageVersion: r.package_version ? String(r.package_version) : undefined,
    fixedVersion: r.fixed_version ? String(r.fixed_version) : undefined,
    location: JSON.parse(String(r.location)),
    description: String(r.description),
    evidence: String(r.evidence),
    impact: String(r.impact),
    remediation: String(r.remediation),
    suggestedPatch: r.suggested_patch ? JSON.parse(String(r.suggested_patch)) : undefined,
    fingerprint: String(r.fingerprint),
    source: r.source as SecurityFinding['source'],
    createdAt: String(r.created_at),
    updatedAt: String(r.updated_at),
  };
}

function mapRepoRow(r: Record<string, unknown>): Repository {
  return {
    id: String(r.id),
    organizationId: String(r.organization_id),
    provider: r.provider as Repository['provider'],
    externalId: r.external_id ? String(r.external_id) : undefined,
    fullName: String(r.full_name),
    name: String(r.name),
    owner: String(r.owner),
    defaultBranch: String(r.default_branch),
    localPath: r.local_path ? String(r.local_path) : undefined,
    cloneUrl: r.clone_url ? String(r.clone_url) : undefined,
    isPrivate: Boolean(r.is_private),
    autoReviewEnabled: Boolean(r.auto_review_enabled),
    scanFrequency: r.scan_frequency as Repository['scanFrequency'],
    rulesConfig: JSON.parse(String(r.rules_config)),
    lastScanId: r.last_scan_id ? String(r.last_scan_id) : undefined,
    lastScanAt: r.last_scan_at ? String(r.last_scan_at) : undefined,
    lastScanSummary: r.last_scan_summary ? JSON.parse(String(r.last_scan_summary)) : undefined,
    createdAt: String(r.created_at),
    updatedAt: String(r.updated_at),
  };
}

function mapScanRow(r: Record<string, unknown>): SecurityScan {
  return {
    id: String(r.id),
    organizationId: String(r.organization_id),
    repositoryId: r.repository_id ? String(r.repository_id) : undefined,
    repositoryName: r.repository_name ? String(r.repository_name) : undefined,
    targetPath: r.target_path ? String(r.target_path) : undefined,
    targetUrl: r.target_url ? String(r.target_url) : undefined,
    type: r.type as SecurityScan['type'],
    status: r.status as SecurityScan['status'],
    branch: r.branch ? String(r.branch) : undefined,
    commitSha: r.commit_sha ? String(r.commit_sha) : undefined,
    progress: Number(r.progress),
    filesScanned: Number(r.files_scanned),
    summary: JSON.parse(String(r.summary)),
    logs: JSON.parse(String(r.logs)),
    startedAt: String(r.started_at),
    completedAt: r.completed_at ? String(r.completed_at) : undefined,
    error: r.error ? String(r.error) : undefined,
    triggeredBy: String(r.triggered_by),
  };
}

function getDefaultAiCredentials(db: DatabaseSync, orgId: string): ProviderCredentials | undefined {
  const row = db
    .prepare(
      `SELECT provider, endpoint, model, encrypted_api_key, max_context_tokens
       FROM ai_providers WHERE organization_id = ? ORDER BY is_default DESC, created_at DESC LIMIT 1`
    )
    .get(orgId) as Record<string, unknown> | undefined;
  if (!row) return undefined;
  let apiKey: string | undefined;
  if (row.encrypted_api_key) {
    try {
      apiKey = decryptSecret(String(row.encrypted_api_key));
    } catch {
      apiKey = undefined;
    }
  }
  return {
    provider: row.provider as ProviderCredentials['provider'],
    endpoint: String(row.endpoint),
    model: String(row.model),
    apiKey,
    maxTokens: Math.min(4096, Number(row.max_context_tokens ?? 2048)),
  };
}

export function createApp(db: DatabaseSync): { app: Express; scanWorker: ScanWorker } {
  const app = express();
  const scanWorker = new ScanWorker(db);
  const requireAuth = createAuthMiddleware(db);

  app.use(helmet({ contentSecurityPolicy: false }));
  const allowedOrigins = (
    process.env.CORS_ORIGIN ?? 'http://localhost:5173,http://localhost:5174,http://localhost:1420'
  )
    .split(',')
    .map((o) => o.trim());
  app.use(
    cors({
      origin: (origin, cb) => {
        if (!origin || allowedOrigins.includes(origin)) cb(null, true);
        else cb(null, false);
      },
      credentials: true,
    })
  );

  // Raw body capture for GitHub webhook signature verification
  app.use(
    express.json({
      limit: '4mb',
      verify: (req, _res, buf) => {
        (req as express.Request & { rawBody?: Buffer }).rawBody = buf;
      },
    })
  );

  const apiLimiter = rateLimit({
    windowMs: 60 * 1000,
    max: 240,
    standardHeaders: true,
    legacyHeaders: false,
  });
  app.use('/api/', apiLimiter);

  app.get('/api/health', (_req, res) => {
    res.json({ status: 'ok', service: 'sentinel-api', timestamp: new Date().toISOString() });
  });

  // ---------------------------------------------------------------------------
  // AUTHENTICATION
  // ---------------------------------------------------------------------------
  const registerSchema = z.object({
    email: z.string().email(),
    password: z.string().min(8),
    name: z.string().min(1).max(100),
    organizationName: z.string().min(1).max(100).optional(),
  });

  app.post('/api/v1/auth/register', (req, res) => {
    const parsed = registerSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid registration data', details: parsed.error.flatten() });
      return;
    }
    const { email, password, name, organizationName } = parsed.data;
    const normalizedEmail = email.toLowerCase().trim();

    const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(normalizedEmail);
    if (existing) {
      res.status(409).json({ error: 'An account with this email already exists.' });
      return;
    }

    const now = new Date().toISOString();
    const userId = generateId('usr');
    const orgId = generateId('org');
    const orgName = organizationName?.trim() || `${name}'s Workspace`;
    const slug = `${orgName.toLowerCase().replace(/[^a-z0-9]+/g, '-').slice(0, 30)}-${crypto.randomBytes(3).toString('hex')}`;

    db.prepare(
      'INSERT INTO users (id, email, name, password_hash, created_at) VALUES (?, ?, ?, ?, ?)'
    ).run(userId, normalizedEmail, name.trim(), hashPassword(password), now);

    db.prepare(
      "INSERT INTO organizations (id, name, slug, plan, created_at) VALUES (?, ?, ?, 'free', ?)"
    ).run(orgId, orgName, slug, now);

    db.prepare(
      "INSERT INTO organization_members (organization_id, user_id, role, joined_at) VALUES (?, ?, 'owner', ?)"
    ).run(orgId, userId, now);

    recordAuditLog(db, {
      organizationId: orgId,
      userId,
      userEmail: normalizedEmail,
      action: 'auth.register',
      resourceType: 'user',
      resourceId: userId,
      ipAddress: req.ip,
    });

    const token = signJwt({ sub: userId, email: normalizedEmail, orgId, role: 'owner' });
    res.cookie('sentinel_session', token, {
      httpOnly: true,
      sameSite: 'lax',
      secure: process.env.NODE_ENV === 'production',
      maxAge: 7 * 24 * 60 * 60 * 1000,
    });
    res.status(201).json({
      token,
      user: { id: userId, email: normalizedEmail, name: name.trim(), createdAt: now },
      organization: { id: orgId, name: orgName, slug, plan: 'free', createdAt: now },
      role: 'owner',
    });
  });

  app.post('/api/v1/auth/login', (req, res) => {
    const schema = z.object({ email: z.string().email(), password: z.string().min(1) });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Email and password are required.' });
      return;
    }

    const email = parsed.data.email.toLowerCase().trim();
    const user = db
      .prepare('SELECT id, email, name, password_hash, created_at FROM users WHERE email = ?')
      .get(email) as Record<string, unknown> | undefined;

    if (!user || !verifyPassword(parsed.data.password, String(user.password_hash))) {
      res.status(401).json({ error: 'Invalid email or password.' });
      return;
    }

    const membership = db
      .prepare(
        `SELECT o.id, o.name, o.slug, o.plan, o.created_at, m.role
         FROM organization_members m
         JOIN organizations o ON o.id = m.organization_id
         WHERE m.user_id = ? LIMIT 1`
      )
      .get(String(user.id)) as Record<string, unknown> | undefined;

    if (!membership) {
      res.status(403).json({ error: 'No organization membership found for user.' });
      return;
    }

    const token = signJwt({
      sub: String(user.id),
      email,
      orgId: String(membership.id),
      role: String(membership.role),
    });

    recordAuditLog(db, {
      organizationId: String(membership.id),
      userId: String(user.id),
      userEmail: email,
      action: 'auth.login',
      resourceType: 'session',
      ipAddress: req.ip,
    });

    res.cookie('sentinel_session', token, {
      httpOnly: true,
      sameSite: 'lax',
      secure: process.env.NODE_ENV === 'production',
      maxAge: 7 * 24 * 60 * 60 * 1000,
    });

    res.json({
      token,
      user: {
        id: String(user.id),
        email,
        name: String(user.name),
        createdAt: String(user.created_at),
      },
      organization: {
        id: String(membership.id),
        name: String(membership.name),
        slug: String(membership.slug),
        plan: String(membership.plan),
        createdAt: String(membership.created_at),
      },
      role: String(membership.role),
    });
  });

  app.post('/api/v1/auth/logout', (_req, res) => {
    res.clearCookie('sentinel_session');
    res.json({ ok: true });
  });

  app.get('/api/v1/auth/me', requireAuth, (req, res) => {
    const org = db
      .prepare('SELECT id, name, slug, plan, created_at FROM organizations WHERE id = ?')
      .get(req.auth!.organizationId) as Record<string, unknown>;
    res.json({
      user: {
        id: req.auth!.userId,
        email: req.auth!.email,
        name: req.auth!.name,
      },
      organization: {
        id: String(org.id),
        name: String(org.name),
        slug: String(org.slug),
        plan: String(org.plan),
        createdAt: String(org.created_at),
      },
      role: req.auth!.role,
    });
  });

  // ---------------------------------------------------------------------------
  // OVERVIEW DASHBOARD (100% REAL DATA)
  // ---------------------------------------------------------------------------
  app.get('/api/v1/overview', requireAuth, (req, res) => {
    const orgId = req.auth!.organizationId;

    const repoCount = Number(
      (
        db
          .prepare('SELECT COUNT(*) as c FROM repositories WHERE organization_id = ?')
          .get(orgId) as { c: number }
      ).c
    );

    const findingRows = db
      .prepare('SELECT * FROM findings WHERE organization_id = ?')
      .all(orgId) as Record<string, unknown>[];
    const allFindings = findingRows.map(mapFindingRow);
    const openFindings = allFindings.filter((f) => f.status === 'open');
    const severityDistribution = summarizeFindings(openFindings);

    const recentScans = (
      db
        .prepare(
          'SELECT * FROM scans WHERE organization_id = ? ORDER BY started_at DESC LIMIT 8'
        )
        .all(orgId) as Record<string, unknown>[]
    ).map(mapScanRow);

    const reviewRows = db
      .prepare(
        'SELECT * FROM pull_request_reviews WHERE organization_id = ? ORDER BY created_at DESC LIMIT 6'
      )
      .all(orgId) as Record<string, unknown>[];

    const recentReviews: PullRequestReview[] = reviewRows.map((r) => ({
      id: String(r.id),
      organizationId: String(r.organization_id),
      repositoryId: String(r.repository_id),
      repositoryName: String(r.repository_name),
      prNumber: Number(r.pr_number),
      title: String(r.title),
      author: String(r.author),
      sourceBranch: String(r.source_branch),
      targetBranch: String(r.target_branch),
      commitSha: String(r.commit_sha),
      status: r.status as PullRequestReview['status'],
      verdict: r.verdict as PullRequestReview['verdict'],
      executiveSummary: String(r.executive_summary),
      securityAssessment: String(r.security_assessment),
      importantChanges: JSON.parse(String(r.important_changes)),
      riskScore: Number(r.risk_score),
      files: JSON.parse(String(r.files)),
      findings: allFindings.filter((f) => f.reviewId === String(r.id)),
      inlineComments: JSON.parse(String(r.inline_comments)),
      createdAt: String(r.created_at),
      completedAt: r.completed_at ? String(r.completed_at) : undefined,
    }));

    // Real posture score (null if no scans have completed yet)
    const completedScans = recentScans.filter((s) => s.status === 'completed').length;
    const penalty =
      severityDistribution.critical * 20 +
      severityDistribution.high * 10 +
      severityDistribution.medium * 4 +
      severityDistribution.low * 1;
    const securityPostureScore =
      completedScans === 0 && recentReviews.length === 0
        ? null
        : Math.max(0, Math.min(100, 100 - penalty));

    // Vulnerability trend grouped by real finding creation dates
    const trendMap = new Map<
      string,
      { date: string; critical: number; high: number; medium: number; low: number }
    >();
    for (const f of allFindings) {
      const date = f.createdAt.slice(0, 10);
      const entry = trendMap.get(date) ?? { date, critical: 0, high: 0, medium: 0, low: 0 };
      if (f.severity === 'critical') entry.critical++;
      else if (f.severity === 'high') entry.high++;
      else if (f.severity === 'medium') entry.medium++;
      else if (f.severity === 'low') entry.low++;
      trendMap.set(date, entry);
    }

    const recommendedActions: OverviewMetrics['recommendedActions'] = [];
    const topCritical = openFindings.find((f) => f.severity === 'critical');
    if (topCritical) {
      recommendedActions.push({
        id: `act_${topCritical.id}`,
        priority: 'critical',
        title: `Remediate critical finding: ${topCritical.title}`,
        description: `Detected in ${topCritical.location.filePath}:${topCritical.location.startLine}.`,
        actionType: 'review_finding',
        targetId: topCritical.id,
      });
    }
    if (repoCount === 0) {
      recommendedActions.push({
        id: 'act_connect_repo',
        priority: 'info',
        title: 'Connect your first repository',
        description: 'Add a GitHub repository or local codebase path to run real SAST, secret, and dependency scans.',
        actionType: 'connect_repo',
      });
    }
    const aiCount = Number(
      (
        db
          .prepare('SELECT COUNT(*) as c FROM ai_providers WHERE organization_id = ?')
          .get(orgId) as { c: number }
      ).c
    );
    if (aiCount === 0) {
      recommendedActions.push({
        id: 'act_config_ai',
        priority: 'low',
        title: 'Configure an AI provider (Ollama, OpenAI, or Anthropic)',
        description: 'Enable contextual PR reasoning and LLM-assisted patch generation alongside deterministic scanners.',
        actionType: 'configure_ai',
      });
    }

    const metrics: OverviewMetrics = {
      securityPostureScore,
      connectedRepositories: repoCount,
      activeProjects: repoCount,
      totalFindings: allFindings.length,
      openFindings: openFindings.length,
      criticalVulnerabilities: severityDistribution.critical,
      highVulnerabilities: severityDistribution.high,
      severityDistribution,
      recentScans,
      recentReviews,
      vulnerabilityTrend: [...trendMap.values()].sort((a, b) => a.date.localeCompare(b.date)),
      recommendedActions,
    };

    res.json(metrics);
  });

  // ---------------------------------------------------------------------------
  // REPOSITORIES
  // ---------------------------------------------------------------------------
  app.get('/api/v1/repositories', requireAuth, (req, res) => {
    const rows = db
      .prepare('SELECT * FROM repositories WHERE organization_id = ? ORDER BY updated_at DESC')
      .all(req.auth!.organizationId) as Record<string, unknown>[];
    res.json({ repositories: rows.map(mapRepoRow) });
  });

  app.post('/api/v1/repositories', requireAuth, requireRole(['owner', 'admin', 'member']), (req, res) => {
    const schema = z.object({
      provider: z.enum(['github', 'gitlab', 'bitbucket', 'local']).default('local'),
      fullName: z.string().min(1).max(200),
      defaultBranch: z.string().default('main'),
      localPath: z.string().optional(),
      cloneUrl: z.string().url().optional(),
      isPrivate: z.boolean().default(true),
      autoReviewEnabled: z.boolean().default(true),
      scanFrequency: z.enum(['manual', 'on_push', 'daily', 'weekly']).default('manual'),
      rulesConfig: z.record(z.unknown()).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid repository configuration', details: parsed.error.flatten() });
      return;
    }

    const d = parsed.data;
    if (!d.localPath && !d.cloneUrl) {
      res.status(400).json({ error: 'Provide either a localPath or a git cloneUrl.' });
      return;
    }

    const parts = d.fullName.split('/');
    const owner = parts.length > 1 ? parts[0] : 'local';
    const name = parts.length > 1 ? parts.slice(1).join('/') : d.fullName;
    const id = generateId('repo');
    const now = new Date().toISOString();
    const rules: RepositoryRulesConfig = { ...DEFAULT_RULES, ...(d.rulesConfig as Partial<RepositoryRulesConfig>) };

    db.prepare(
      `INSERT INTO repositories (
        id, organization_id, provider, full_name, name, owner, default_branch,
        local_path, clone_url, is_private, auto_review_enabled, scan_frequency,
        rules_config, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      id,
      req.auth!.organizationId,
      d.provider,
      d.fullName,
      name,
      owner,
      d.defaultBranch,
      d.localPath ?? null,
      d.cloneUrl ?? null,
      d.isPrivate ? 1 : 0,
      d.autoReviewEnabled ? 1 : 0,
      d.scanFrequency,
      JSON.stringify(rules),
      now,
      now
    );

    recordAuditLog(db, {
      organizationId: req.auth!.organizationId,
      userId: req.auth!.userId,
      userEmail: req.auth!.email,
      action: 'repository.connect',
      resourceType: 'repository',
      resourceId: id,
      metadata: { fullName: d.fullName, provider: d.provider },
    });

    const created = db.prepare('SELECT * FROM repositories WHERE id = ?').get(id) as Record<
      string,
      unknown
    >;
    res.status(201).json({ repository: mapRepoRow(created) });
  });

  app.patch('/api/v1/repositories/:id', requireAuth, requireRole(['owner', 'admin', 'member']), (req, res) => {
    const repo = db
      .prepare('SELECT * FROM repositories WHERE id = ? AND organization_id = ?')
      .get(req.params.id, req.auth!.organizationId) as Record<string, unknown> | undefined;
    if (!repo) {
      res.status(404).json({ error: 'Repository not found' });
      return;
    }
    const existing = mapRepoRow(repo);
    const autoReviewEnabled =
      typeof req.body.autoReviewEnabled === 'boolean'
        ? req.body.autoReviewEnabled
        : existing.autoReviewEnabled;
    const scanFrequency = req.body.scanFrequency ?? existing.scanFrequency;
    const rulesConfig = req.body.rulesConfig
      ? { ...existing.rulesConfig, ...req.body.rulesConfig }
      : existing.rulesConfig;

    db.prepare(
      `UPDATE repositories SET auto_review_enabled = ?, scan_frequency = ?, rules_config = ?, updated_at = ?
       WHERE id = ? AND organization_id = ?`
    ).run(
      autoReviewEnabled ? 1 : 0,
      scanFrequency,
      JSON.stringify(rulesConfig),
      new Date().toISOString(),
      req.params.id,
      req.auth!.organizationId
    );
    const updated = db.prepare('SELECT * FROM repositories WHERE id = ?').get(req.params.id) as Record<
      string,
      unknown
    >;
    res.json({ repository: mapRepoRow(updated) });
  });

  app.delete('/api/v1/repositories/:id', requireAuth, requireRole(['owner', 'admin']), (req, res) => {
    const info = db
      .prepare('DELETE FROM repositories WHERE id = ? AND organization_id = ?')
      .run(req.params.id, req.auth!.organizationId);
    if (info.changes === 0) {
      res.status(404).json({ error: 'Repository not found' });
      return;
    }
    res.json({ deleted: true });
  });

  // ---------------------------------------------------------------------------
  // SECURITY SCANS
  // ---------------------------------------------------------------------------
  app.get('/api/v1/scans', requireAuth, (req, res) => {
    const rows = db
      .prepare('SELECT * FROM scans WHERE organization_id = ? ORDER BY started_at DESC LIMIT 50')
      .all(req.auth!.organizationId) as Record<string, unknown>[];
    res.json({ scans: rows.map(mapScanRow) });
  });

  app.get('/api/v1/scans/compare', requireAuth, (req, res) => {
    const baseId = String(req.query.base ?? '');
    const headId = String(req.query.head ?? '');
    if (!baseId || !headId) {
      res.status(400).json({ error: 'Provide both base and head scan IDs.' });
      return;
    }
    const baseFindings = (
      db
        .prepare('SELECT * FROM findings WHERE scan_id = ? AND organization_id = ?')
        .all(baseId, req.auth!.organizationId) as Record<string, unknown>[]
    ).map(mapFindingRow);
    const headFindings = (
      db
        .prepare('SELECT * FROM findings WHERE scan_id = ? AND organization_id = ?')
        .all(headId, req.auth!.organizationId) as Record<string, unknown>[]
    ).map(mapFindingRow);

    const baseSet = new Set(baseFindings.map((f) => f.fingerprint));
    const headSet = new Set(headFindings.map((f) => f.fingerprint));

    res.json({
      baseScanId: baseId,
      headScanId: headId,
      introduced: headFindings.filter((f) => !baseSet.has(f.fingerprint)),
      resolved: baseFindings.filter((f) => !headSet.has(f.fingerprint)),
      unchangedCount: headFindings.filter((f) => baseSet.has(f.fingerprint)).length,
    });
  });

  app.get('/api/v1/scans/:id', requireAuth, (req, res) => {
    const row = db
      .prepare('SELECT * FROM scans WHERE id = ? AND organization_id = ?')
      .get(req.params.id, req.auth!.organizationId) as Record<string, unknown> | undefined;
    if (!row) {
      res.status(404).json({ error: 'Scan not found' });
      return;
    }
    const findings = (
      db
        .prepare('SELECT * FROM findings WHERE scan_id = ? AND organization_id = ?')
        .all(req.params.id, req.auth!.organizationId) as Record<string, unknown>[]
    ).map(mapFindingRow);
    res.json({ scan: mapScanRow(row), findings });
  });

  app.post('/api/v1/repositories/:id/scan', requireAuth, (req, res) => {
    const repoRow = db
      .prepare('SELECT * FROM repositories WHERE id = ? AND organization_id = ?')
      .get(req.params.id, req.auth!.organizationId) as Record<string, unknown> | undefined;
    if (!repoRow) {
      res.status(404).json({ error: 'Repository not found' });
      return;
    }
    const repo = mapRepoRow(repoRow);
    const scanId = generateId('scn');
    const now = new Date().toISOString();
    const emptySummary: SeverityCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 };

    db.prepare(
      `INSERT INTO scans (
        id, organization_id, repository_id, repository_name, target_path,
        type, status, branch, progress, files_scanned, summary, logs, started_at, triggered_by
      ) VALUES (?, ?, ?, ?, ?, ?, 'queued', ?, 0, 0, ?, ?, ?, ?)`
    ).run(
      scanId,
      req.auth!.organizationId,
      repo.id,
      repo.fullName,
      repo.localPath ?? null,
      req.body?.type ?? 'full',
      repo.defaultBranch,
      JSON.stringify(emptySummary),
      JSON.stringify([]),
      now,
      req.auth!.email
    );

    // Run in background worker
    void scanWorker.enqueueDirectoryOrRepoScan({
      scanId,
      organizationId: req.auth!.organizationId,
      repositoryId: repo.id,
      localPath: repo.localPath,
      cloneUrl: repo.cloneUrl,
      branch: repo.defaultBranch,
      rules: repo.rulesConfig,
    });

    recordAuditLog(db, {
      organizationId: req.auth!.organizationId,
      userId: req.auth!.userId,
      userEmail: req.auth!.email,
      action: 'scan.start',
      resourceType: 'scan',
      resourceId: scanId,
      metadata: { repository: repo.fullName },
    });

    const scanRow = db.prepare('SELECT * FROM scans WHERE id = ?').get(scanId) as Record<
      string,
      unknown
    >;
    res.status(202).json({ scan: mapScanRow(scanRow) });
  });

  app.post('/api/v1/scans/:id/cancel', requireAuth, (req, res) => {
    const cancelled = scanWorker.cancelScan(String(req.params.id));
    if (!cancelled) {
      res.status(409).json({ error: 'Scan is not currently running.' });
      return;
    }
    res.json({ cancelled: true });
  });

  // ---------------------------------------------------------------------------
  // FINDINGS & SENTINEL FIX
  // ---------------------------------------------------------------------------
  app.get('/api/v1/findings', requireAuth, (req, res) => {
    const conditions = ['organization_id = ?'];
    const params: string[] = [req.auth!.organizationId];

    if (req.query.severity) {
      conditions.push('severity = ?');
      params.push(String(req.query.severity));
    }
    if (req.query.category) {
      conditions.push('category = ?');
      params.push(String(req.query.category));
    }
    if (req.query.status) {
      conditions.push('status = ?');
      params.push(String(req.query.status));
    }
    if (req.query.repositoryId) {
      conditions.push('repository_id = ?');
      params.push(String(req.query.repositoryId));
    }

    const rows = db
      .prepare(`SELECT * FROM findings WHERE ${conditions.join(' AND ')} ORDER BY created_at DESC LIMIT 300`)
      .all(...params) as Record<string, unknown>[];

    res.json({ findings: rows.map(mapFindingRow) });
  });

  app.patch('/api/v1/findings/:id', requireAuth, (req, res) => {
    const schema = z.object({
      status: z.enum(['open', 'in_progress', 'resolved', 'dismissed', 'fixed']),
      dismissReason: z.string().max(500).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid status update' });
      return;
    }
    const info = db
      .prepare(
        'UPDATE findings SET status = ?, dismiss_reason = ?, updated_at = ? WHERE id = ? AND organization_id = ?'
      )
      .run(
        parsed.data.status,
        parsed.data.dismissReason ?? null,
        new Date().toISOString(),
        req.params.id,
        req.auth!.organizationId
      );
    if (info.changes === 0) {
      res.status(404).json({ error: 'Finding not found' });
      return;
    }
    const row = db.prepare('SELECT * FROM findings WHERE id = ?').get(req.params.id) as Record<
      string,
      unknown
    >;
    res.json({ finding: mapFindingRow(row) });
  });

  app.post('/api/v1/findings/:id/fix', requireAuth, async (req, res) => {
    const row = db
      .prepare('SELECT * FROM findings WHERE id = ? AND organization_id = ?')
      .get(req.params.id, req.auth!.organizationId) as Record<string, unknown> | undefined;
    if (!row) {
      res.status(404).json({ error: 'Finding not found' });
      return;
    }
    const finding = mapFindingRow(row);

    // Load file content from repository localPath if available, else use snippet/evidence
    let fileContent = finding.location.snippet ?? finding.evidence;
    if (finding.repositoryId) {
      const repoRow = db
        .prepare('SELECT local_path FROM repositories WHERE id = ? AND organization_id = ?')
        .get(finding.repositoryId, req.auth!.organizationId) as { local_path?: string } | undefined;
      if (repoRow?.local_path) {
        const resolved = path.resolve(repoRow.local_path, finding.location.filePath);
        if (resolved.startsWith(path.resolve(repoRow.local_path))) {
          try {
            fileContent = await fs.readFile(resolved, 'utf8');
          } catch {
            // fallback to snippet
          }
        }
      }
    }

    try {
      const aiCreds = getDefaultAiCredentials(db, req.auth!.organizationId);
      const patch = await generateValidatedPatch({
        finding,
        fileContent,
        aiProvider: aiCreds,
      });

      db.prepare('UPDATE findings SET suggested_patch = ?, updated_at = ? WHERE id = ?').run(
        JSON.stringify(patch),
        new Date().toISOString(),
        finding.id
      );

      res.json({ patch });
    } catch (err) {
      res.status(422).json({
        error: err instanceof Error ? err.message : 'Unable to generate automated patch.',
      });
    }
  });

  app.post('/api/v1/findings/:id/apply-patch', requireAuth, async (req, res) => {
    const row = db
      .prepare('SELECT * FROM findings WHERE id = ? AND organization_id = ?')
      .get(req.params.id, req.auth!.organizationId) as Record<string, unknown> | undefined;
    if (!row) {
      res.status(404).json({ error: 'Finding not found' });
      return;
    }
    const finding = mapFindingRow(row);
    if (!finding.suggestedPatch) {
      res.status(400).json({ error: 'Generate a patch before applying.' });
      return;
    }

    if (!finding.repositoryId) {
      res.status(400).json({ error: 'Finding is not linked to a local repository.' });
      return;
    }
    const repoRow = db
      .prepare('SELECT local_path FROM repositories WHERE id = ? AND organization_id = ?')
      .get(finding.repositoryId, req.auth!.organizationId) as { local_path?: string } | undefined;

    if (!repoRow?.local_path) {
      res.status(400).json({
        error: 'Direct patch application is only supported for local repositories. For remote GitHub repos, use PR remediation.',
      });
      return;
    }

    const baseDir = path.resolve(repoRow.local_path);
    const targetFile = path.resolve(baseDir, finding.location.filePath);
    if (!targetFile.startsWith(baseDir + path.sep)) {
      res.status(403).json({ error: 'Path traversal blocked.' });
      return;
    }

    const content = await fs.readFile(targetFile, 'utf8');
    const lines = content.split(/\r?\n/);
    const idx = finding.location.startLine - 1;
    if (idx < 0 || idx >= lines.length) {
      res.status(409).json({ error: 'Target line out of range; file may have changed.' });
      return;
    }
    lines[idx] = finding.suggestedPatch.patchedCode;
    await fs.writeFile(targetFile, lines.join('\n'), 'utf8');

    const appliedPatch: SuggestedPatch = { ...finding.suggestedPatch, status: 'applied' };
    db.prepare(
      "UPDATE findings SET status = 'fixed', suggested_patch = ?, updated_at = ? WHERE id = ?"
    ).run(JSON.stringify(appliedPatch), new Date().toISOString(), finding.id);

    recordAuditLog(db, {
      organizationId: req.auth!.organizationId,
      userId: req.auth!.userId,
      userEmail: req.auth!.email,
      action: 'fix.apply_patch',
      resourceType: 'finding',
      resourceId: finding.id,
      metadata: { filePath: finding.location.filePath, line: finding.location.startLine },
    });

    res.json({ applied: true, patch: appliedPatch });
  });

  // ---------------------------------------------------------------------------
  // PULL REQUEST REVIEWS (CodeRabbit-inspired workflow)
  // ---------------------------------------------------------------------------
  app.get('/api/v1/reviews', requireAuth, (req, res) => {
    const rows = db
      .prepare(
        'SELECT * FROM pull_request_reviews WHERE organization_id = ? ORDER BY created_at DESC LIMIT 50'
      )
      .all(req.auth!.organizationId) as Record<string, unknown>[];

    const reviews = rows.map((r) => {
      const fRows = db
        .prepare('SELECT * FROM findings WHERE review_id = ?')
        .all(String(r.id)) as Record<string, unknown>[];
      return {
        id: String(r.id),
        organizationId: String(r.organization_id),
        repositoryId: String(r.repository_id),
        repositoryName: String(r.repository_name),
        prNumber: Number(r.pr_number),
        title: String(r.title),
        author: String(r.author),
        sourceBranch: String(r.source_branch),
        targetBranch: String(r.target_branch),
        commitSha: String(r.commit_sha),
        status: r.status,
        verdict: r.verdict,
        executiveSummary: String(r.executive_summary),
        securityAssessment: String(r.security_assessment),
        importantChanges: JSON.parse(String(r.important_changes)),
        riskScore: Number(r.risk_score),
        files: JSON.parse(String(r.files)),
        findings: fRows.map(mapFindingRow),
        inlineComments: JSON.parse(String(r.inline_comments)),
        createdAt: String(r.created_at),
        completedAt: r.completed_at ? String(r.completed_at) : undefined,
      };
    });

    res.json({ reviews });
  });

  app.post('/api/v1/reviews', requireAuth, async (req, res) => {
    const schema = z.object({
      repositoryId: z.string().optional(),
      repositoryName: z.string().min(1),
      prNumber: z.number().int().positive().default(1),
      title: z.string().min(1).max(300),
      author: z.string().default('developer'),
      sourceBranch: z.string().default('feature/changes'),
      targetBranch: z.string().default('main'),
      commitSha: z.string().default('HEAD'),
      diffText: z.string().min(1),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid pull request review input', details: parsed.error.flatten() });
      return;
    }

    const d = parsed.data;
    const aiCreds = getDefaultAiCredentials(db, req.auth!.organizationId);
    const analysis = await analyzePullRequest({
      prTitle: d.title,
      diffText: d.diffText,
      aiProvider: aiCreds,
    });

    const reviewId = generateId('rev');
    const now = new Date().toISOString();
    const repoId = d.repositoryId ?? 'manual';

    db.prepare(
      `INSERT INTO pull_request_reviews (
        id, organization_id, repository_id, repository_name, pr_number, title, author,
        source_branch, target_branch, commit_sha, status, verdict,
        executive_summary, security_assessment, important_changes, risk_score,
        files, inline_comments, created_at, completed_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'completed', ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      reviewId,
      req.auth!.organizationId,
      repoId,
      d.repositoryName,
      d.prNumber,
      d.title,
      d.author,
      d.sourceBranch,
      d.targetBranch,
      d.commitSha,
      analysis.verdict,
      analysis.executiveSummary,
      analysis.securityAssessment,
      JSON.stringify(analysis.importantChanges),
      analysis.riskScore,
      JSON.stringify(analysis.files),
      JSON.stringify(analysis.inlineComments),
      now,
      now
    );

    const savedFindings: SecurityFinding[] = [];
    for (const f of analysis.findings) {
      const fId = generateId('fnd');
      db.prepare(
        `INSERT INTO findings (
          id, organization_id, scan_id, repository_id, review_id,
          rule_id, title, severity, confidence, category, status,
          cwe_id, owasp_category, cve_id, package_name, package_version, fixed_version,
          location, description, evidence, impact, remediation,
          suggested_patch, fingerprint, source, created_at, updated_at
        ) VALUES (?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(
        fId,
        req.auth!.organizationId,
        d.repositoryId ?? null,
        reviewId,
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
        f.suggestedPatch ? JSON.stringify({ ...f.suggestedPatch, findingId: fId }) : null,
        f.fingerprint,
        f.source,
        now,
        now
      );
      savedFindings.push({ ...f, id: fId, reviewId });
    }

    res.status(201).json({
      review: {
        id: reviewId,
        organizationId: req.auth!.organizationId,
        repositoryId: repoId,
        repositoryName: d.repositoryName,
        prNumber: d.prNumber,
        title: d.title,
        author: d.author,
        sourceBranch: d.sourceBranch,
        targetBranch: d.targetBranch,
        commitSha: d.commitSha,
        status: 'completed',
        verdict: analysis.verdict,
        executiveSummary: analysis.executiveSummary,
        securityAssessment: analysis.securityAssessment,
        importantChanges: analysis.importantChanges,
        riskScore: analysis.riskScore,
        files: analysis.files,
        findings: savedFindings,
        inlineComments: analysis.inlineComments,
        createdAt: now,
        completedAt: now,
      },
    });
  });

  app.patch('/api/v1/reviews/:id/comments/:commentId', requireAuth, (req, res) => {
    const row = db
      .prepare('SELECT inline_comments FROM pull_request_reviews WHERE id = ? AND organization_id = ?')
      .get(req.params.id, req.auth!.organizationId) as { inline_comments: string } | undefined;
    if (!row) {
      res.status(404).json({ error: 'Review not found' });
      return;
    }
    const comments = JSON.parse(row.inline_comments) as Array<{ id: string; resolved: boolean }>;
    const updated = comments.map((c) =>
      c.id === req.params.commentId ? { ...c, resolved: Boolean(req.body.resolved) } : c
    );
    db.prepare('UPDATE pull_request_reviews SET inline_comments = ? WHERE id = ?').run(
      JSON.stringify(updated),
      req.params.id
    );
    res.json({ inlineComments: updated });
  });

  // ---------------------------------------------------------------------------
  // AUTHORIZED WEB SECURITY ASSESSMENT
  // ---------------------------------------------------------------------------
  app.get('/api/v1/web-targets', requireAuth, (req, res) => {
    const rows = db
      .prepare('SELECT * FROM web_targets WHERE organization_id = ? ORDER BY created_at DESC')
      .all(req.auth!.organizationId) as Record<string, unknown>[];
    const targets: WebAssessmentTarget[] = rows.map((r) => ({
      id: String(r.id),
      organizationId: String(r.organization_id),
      domain: String(r.domain),
      baseUrl: String(r.base_url),
      verificationMethod: r.verification_method as WebAssessmentTarget['verificationMethod'],
      verificationToken: String(r.verification_token),
      verified: Boolean(r.verified),
      verifiedAt: r.verified_at ? String(r.verified_at) : undefined,
      activeTestingAuthorized: Boolean(r.active_testing_authorized),
      allowlistPaths: JSON.parse(String(r.allowlist_paths)),
      rateLimitRpm: Number(r.rate_limit_rpm),
      lastAssessmentAt: r.last_assessment_at ? String(r.last_assessment_at) : undefined,
      createdAt: String(r.created_at),
    }));
    res.json({ targets });
  });

  app.post('/api/v1/web-targets', requireAuth, (req, res) => {
    const schema = z.object({
      baseUrl: z.string().url(),
      verificationMethod: z.enum(['dns_txt', 'http_well_known']).default('dns_txt'),
      allowlistPaths: z.array(z.string()).default(['/']),
      rateLimitRpm: z.number().int().min(1).max(120).default(30),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid web assessment target' });
      return;
    }
    const url = new URL(parsed.data.baseUrl);
    const id = generateId('web');
    const token = `sentinel-verify=${crypto.randomBytes(12).toString('hex')}`;
    const now = new Date().toISOString();

    db.prepare(
      `INSERT INTO web_targets (
        id, organization_id, domain, base_url, verification_method, verification_token,
        verified, active_testing_authorized, allowlist_paths, rate_limit_rpm, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, 0, 0, ?, ?, ?)`
    ).run(
      id,
      req.auth!.organizationId,
      url.hostname,
      parsed.data.baseUrl,
      parsed.data.verificationMethod,
      token,
      JSON.stringify(parsed.data.allowlistPaths),
      parsed.data.rateLimitRpm,
      now
    );

    res.status(201).json({
      target: {
        id,
        organizationId: req.auth!.organizationId,
        domain: url.hostname,
        baseUrl: parsed.data.baseUrl,
        verificationMethod: parsed.data.verificationMethod,
        verificationToken: token,
        verified: false,
        activeTestingAuthorized: false,
        allowlistPaths: parsed.data.allowlistPaths,
        rateLimitRpm: parsed.data.rateLimitRpm,
        createdAt: now,
      },
    });
  });

  app.post('/api/v1/web-targets/:id/verify', requireAuth, async (req, res) => {
    const row = db
      .prepare('SELECT * FROM web_targets WHERE id = ? AND organization_id = ?')
      .get(req.params.id, req.auth!.organizationId) as Record<string, unknown> | undefined;
    if (!row) {
      res.status(404).json({ error: 'Target not found' });
      return;
    }
    const target: WebAssessmentTarget = {
      id: String(row.id),
      organizationId: String(row.organization_id),
      domain: String(row.domain),
      baseUrl: String(row.base_url),
      verificationMethod: row.verification_method as WebAssessmentTarget['verificationMethod'],
      verificationToken: String(row.verification_token),
      verified: Boolean(row.verified),
      activeTestingAuthorized: Boolean(row.active_testing_authorized),
      allowlistPaths: JSON.parse(String(row.allowlist_paths)),
      rateLimitRpm: Number(row.rate_limit_rpm),
      createdAt: String(row.created_at),
    };

    const result = await verifyDomainOwnership(target);
    if (result.verified) {
      db.prepare('UPDATE web_targets SET verified = 1, verified_at = ? WHERE id = ?').run(
        new Date().toISOString(),
        target.id
      );
    }
    res.json(result);
  });

  app.post('/api/v1/web-targets/:id/assess', requireAuth, async (req, res) => {
    const row = db
      .prepare('SELECT * FROM web_targets WHERE id = ? AND organization_id = ?')
      .get(req.params.id, req.auth!.organizationId) as Record<string, unknown> | undefined;
    if (!row) {
      res.status(404).json({ error: 'Target not found' });
      return;
    }
    const target: WebAssessmentTarget = {
      id: String(row.id),
      organizationId: String(row.organization_id),
      domain: String(row.domain),
      baseUrl: String(row.base_url),
      verificationMethod: row.verification_method as WebAssessmentTarget['verificationMethod'],
      verificationToken: String(row.verification_token),
      verified: Boolean(row.verified),
      activeTestingAuthorized: Boolean(row.active_testing_authorized),
      allowlistPaths: JSON.parse(String(row.allowlist_paths)),
      rateLimitRpm: Number(row.rate_limit_rpm),
      createdAt: String(row.created_at),
    };

    try {
      const result = await runAuthorizedWebAssessment(target);
      const scanId = generateId('scn');
      const now = new Date().toISOString();
      const summary = summarizeFindings(result.findings);

      db.prepare(
        `INSERT INTO scans (
          id, organization_id, target_url, type, status, progress, files_scanned,
          summary, logs, started_at, completed_at, triggered_by
        ) VALUES (?, ?, ?, 'web', 'completed', 100, 1, ?, ?, ?, ?, ?)`
      ).run(
        scanId,
        req.auth!.organizationId,
        target.baseUrl,
        JSON.stringify(summary),
        JSON.stringify([
          {
            timestamp: now,
            level: 'info',
            stage: 'web',
            message: `Completed authorized passive web assessment on ${target.baseUrl}`,
          },
        ]),
        now,
        now,
        req.auth!.email
      );

      db.prepare('UPDATE web_targets SET last_assessment_at = ? WHERE id = ?').run(now, target.id);
      recordAuditLog(db, {
        organizationId: req.auth!.organizationId,
        userId: req.auth!.userId,
        userEmail: req.auth!.email,
        action: 'web_assessment.run',
        resourceType: 'web_target',
        resourceId: target.id,
        metadata: { domain: target.domain, findings: result.findings.length },
      });

      res.json({ scanId, result });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  // ---------------------------------------------------------------------------
  // AI PROVIDERS & SECURITY ASSISTANT
  // ---------------------------------------------------------------------------
  app.get('/api/v1/ai-providers', requireAuth, (req, res) => {
    const rows = db
      .prepare('SELECT * FROM ai_providers WHERE organization_id = ? ORDER BY created_at DESC')
      .all(req.auth!.organizationId) as Record<string, unknown>[];
    res.json({
      providers: rows.map((r) => ({
        id: String(r.id),
        organizationId: String(r.organization_id),
        provider: r.provider,
        name: String(r.name),
        endpoint: String(r.endpoint),
        model: String(r.model),
        hasApiKey: Boolean(r.encrypted_api_key),
        maxContextTokens: Number(r.max_context_tokens),
        isDefault: Boolean(r.is_default),
        allowCloudSourceUpload: Boolean(r.allow_cloud_source_upload),
        createdAt: String(r.created_at),
      })),
    });
  });

  app.post('/api/v1/ai-providers', requireAuth, requireRole(['owner', 'admin']), (req, res) => {
    const schema = z.object({
      provider: z.enum(['openai', 'anthropic', 'ollama', 'openai_compatible']),
      name: z.string().min(1).max(100),
      endpoint: z.string().url(),
      model: z.string().min(1).max(120),
      apiKey: z.string().optional(),
      maxContextTokens: z.number().int().min(1024).max(200000).default(16000),
      isDefault: z.boolean().default(true),
      allowCloudSourceUpload: z.boolean().default(false),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid AI provider configuration', details: parsed.error.flatten() });
      return;
    }

    const d = parsed.data;
    if (d.isDefault) {
      db.prepare('UPDATE ai_providers SET is_default = 0 WHERE organization_id = ?').run(
        req.auth!.organizationId
      );
    }
    const id = generateId('aip');
    const now = new Date().toISOString();
    db.prepare(
      `INSERT INTO ai_providers (
        id, organization_id, provider, name, endpoint, model, encrypted_api_key,
        max_context_tokens, is_default, allow_cloud_source_upload, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      id,
      req.auth!.organizationId,
      d.provider,
      d.name,
      d.endpoint,
      d.model,
      d.apiKey ? encryptSecret(d.apiKey) : null,
      d.maxContextTokens,
      d.isDefault ? 1 : 0,
      d.allowCloudSourceUpload ? 1 : 0,
      now
    );

    res.status(201).json({
      provider: {
        id,
        organizationId: req.auth!.organizationId,
        provider: d.provider,
        name: d.name,
        endpoint: d.endpoint,
        model: d.model,
        hasApiKey: Boolean(d.apiKey),
        maxContextTokens: d.maxContextTokens,
        isDefault: d.isDefault,
        allowCloudSourceUpload: d.allowCloudSourceUpload,
        createdAt: now,
      },
    });
  });

  app.delete('/api/v1/ai-providers/:id', requireAuth, requireRole(['owner', 'admin']), (req, res) => {
    db.prepare('DELETE FROM ai_providers WHERE id = ? AND organization_id = ?').run(
      req.params.id,
      req.auth!.organizationId
    );
    res.json({ deleted: true });
  });

  app.post('/api/v1/assistant/chat', requireAuth, async (req, res) => {
    const schema = z.object({
      question: z.string().min(1).max(4000),
      history: z
        .array(z.object({ role: z.enum(['user', 'assistant']), content: z.string() }))
        .default([]),
      repositoryId: z.string().optional(),
      findingId: z.string().optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Question is required' });
      return;
    }

    const d = parsed.data;
    const findingRows = d.repositoryId
      ? (db
          .prepare('SELECT * FROM findings WHERE organization_id = ? AND repository_id = ? LIMIT 50')
          .all(req.auth!.organizationId, d.repositoryId) as Record<string, unknown>[])
      : (db
          .prepare('SELECT * FROM findings WHERE organization_id = ? ORDER BY created_at DESC LIMIT 50')
          .all(req.auth!.organizationId) as Record<string, unknown>[]);
    const findings = findingRows.map(mapFindingRow);
    const selectedFinding = d.findingId ? findings.find((f) => f.id === d.findingId) : undefined;

    const aiCreds = getDefaultAiCredentials(db, req.auth!.organizationId);
    try {
      const reply = await askSecurityAssistant(
        d.question,
        d.history,
        {
          findings,
          selectedFinding,
          codeExcerpt: selectedFinding?.location.snippet,
        },
        aiCreds
      );
      res.json(reply);
    } catch (err) {
      res.status(502).json({
        error: `AI provider request failed: ${err instanceof Error ? err.message : String(err)}`,
      });
    }
  });

  // ---------------------------------------------------------------------------
  // REPORTS (PDF / JSON / SARIF)
  // ---------------------------------------------------------------------------
  app.get('/api/v1/reports/export', requireAuth, async (req, res) => {
    const format = String(req.query.format ?? 'pdf').toLowerCase();
    const repositoryId = req.query.repositoryId ? String(req.query.repositoryId) : undefined;

    const org = db
      .prepare('SELECT name FROM organizations WHERE id = ?')
      .get(req.auth!.organizationId) as { name: string };

    const rows = repositoryId
      ? (db
          .prepare('SELECT * FROM findings WHERE organization_id = ? AND repository_id = ?')
          .all(req.auth!.organizationId, repositoryId) as Record<string, unknown>[])
      : (db
          .prepare('SELECT * FROM findings WHERE organization_id = ?')
          .all(req.auth!.organizationId) as Record<string, unknown>[]);

    const findings = rows.map(mapFindingRow);
    const summary = summarizeFindings(findings);
    const scopeLabel = repositoryId ? `Repository ${repositoryId}` : 'Organization-wide';

    if (format === 'sarif') {
      res.setHeader('Content-Disposition', 'attachment; filename="sentinel-report.sarif.json"');
      res.json(findingsToSarif(findings));
      return;
    }

    if (format === 'json') {
      res.setHeader('Content-Disposition', 'attachment; filename="sentinel-report.json"');
      res.json({
        organization: org.name,
        scope: scopeLabel,
        generatedAt: new Date().toISOString(),
        summary,
        findings,
      });
      return;
    }

    const pdf = await generateSecurityReportPdf({
      organizationName: org.name,
      scopeLabel,
      generatedAt: new Date().toISOString(),
      summary,
      findings,
    });
    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('Content-Disposition', 'attachment; filename="sentinel-security-report.pdf"');
    res.send(pdf);
  });

  // ---------------------------------------------------------------------------
  // ORGANIZATION, RBAC, USAGE & AUDIT LOGS
  // ---------------------------------------------------------------------------
  app.get('/api/v1/organization', requireAuth, (req, res) => {
    const org = db
      .prepare('SELECT * FROM organizations WHERE id = ?')
      .get(req.auth!.organizationId) as Record<string, unknown>;
    const members = db
      .prepare(
        `SELECT u.id as userId, u.email, u.name, m.role, m.joined_at as joinedAt
         FROM organization_members m
         JOIN users u ON u.id = m.user_id
         WHERE m.organization_id = ?`
      )
      .all(req.auth!.organizationId);

    const plan = (org.plan as PlanTier) ?? 'free';
    const limits = PLAN_LIMITS[plan];
    const reposUsed = Number(
      (
        db
          .prepare('SELECT COUNT(*) as c FROM repositories WHERE organization_id = ?')
          .get(req.auth!.organizationId) as { c: number }
      ).c
    );
    const monthPrefix = new Date().toISOString().slice(0, 7);
    const scansThisMonth = Number(
      (
        db
          .prepare('SELECT COUNT(*) as c FROM scans WHERE organization_id = ? AND started_at LIKE ?')
          .get(req.auth!.organizationId, `${monthPrefix}%`) as { c: number }
      ).c
    );
    const reviewsThisMonth = Number(
      (
        db
          .prepare(
            'SELECT COUNT(*) as c FROM pull_request_reviews WHERE organization_id = ? AND created_at LIKE ?'
          )
          .get(req.auth!.organizationId, `${monthPrefix}%`) as { c: number }
      ).c
    );

    res.json({
      organization: {
        id: String(org.id),
        name: String(org.name),
        slug: String(org.slug),
        plan,
        createdAt: String(org.created_at),
      },
      members,
      usage: {
        plan,
        limits,
        repositoriesUsed: reposUsed,
        scansThisMonth,
        aiReviewsThisMonth: reviewsThisMonth,
        teamMembersUsed: members.length,
      },
    });
  });

  app.get('/api/v1/organization/audit-logs', requireAuth, (req, res) => {
    const rows = db
      .prepare(
        'SELECT * FROM audit_logs WHERE organization_id = ? ORDER BY created_at DESC LIMIT 100'
      )
      .all(req.auth!.organizationId) as Record<string, unknown>[];
    res.json({
      logs: rows.map((r) => ({
        id: String(r.id),
        organizationId: String(r.organization_id),
        userId: r.user_id ? String(r.user_id) : undefined,
        userEmail: r.user_email ? String(r.user_email) : undefined,
        action: String(r.action),
        resourceType: String(r.resource_type),
        resourceId: r.resource_id ? String(r.resource_id) : undefined,
        metadata: r.metadata ? JSON.parse(String(r.metadata)) : undefined,
        ipAddress: r.ip_address ? String(r.ip_address) : undefined,
        createdAt: String(r.created_at),
      })),
    });
  });

  // ---------------------------------------------------------------------------
  // INTEGRATIONS (GitHub OAuth, Webhooks, GitLab/Bitbucket status)
  // ---------------------------------------------------------------------------
  app.get('/api/v1/integrations/status', requireAuth, (req, res) => {
    const ghConfig = getGitHubConfig();
    const ghConn = db
      .prepare('SELECT github_login, scopes, connected_at FROM github_connections WHERE organization_id = ?')
      .get(req.auth!.organizationId) as Record<string, unknown> | undefined;

    res.json({
      github: {
        oauthConfigured: Boolean(ghConfig),
        connected: Boolean(ghConn),
        login: ghConn ? String(ghConn.github_login) : null,
        scopes: ghConn ? String(ghConn.scopes) : null,
        connectedAt: ghConn ? String(ghConn.connected_at) : null,
        webhookEndpoint: '/api/v1/webhooks/github',
      },
      gitlab: {
        status: 'architecture_ready',
        connected: false,
        message: 'GitLab adapter interface ready; OAuth credentials not yet provisioned.',
      },
      bitbucket: {
        status: 'architecture_ready',
        connected: false,
        message: 'Bitbucket adapter interface ready; OAuth credentials not yet provisioned.',
      },
    });
  });

  app.get('/api/v1/integrations/github/connect', requireAuth, (req, res) => {
    const cfg = getGitHubConfig();
    if (!cfg) {
      res.status(503).json({
        error:
          'GitHub OAuth is not configured on this server. Set GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET in apps/api/.env.',
      });
      return;
    }
    const state = signJwt(
      {
        sub: req.auth!.userId,
        email: req.auth!.email,
        orgId: req.auth!.organizationId,
        role: req.auth!.role as OrganizationRole,
      },
      600
    );
    const authorizeUrl = `https://github.com/login/oauth/authorize?client_id=${encodeURIComponent(cfg.clientId)}&redirect_uri=${encodeURIComponent(cfg.callbackUrl)}&scope=${encodeURIComponent('repo read:user')}&state=${encodeURIComponent(state)}`;
    res.json({ authorizeUrl });
  });

  app.get('/api/v1/integrations/github/callback', async (req, res) => {
    const cfg = getGitHubConfig();
    const code = String(req.query.code ?? '');
    const state = String(req.query.state ?? '');
    if (!cfg || !code || !state) {
      res.status(400).send('Missing OAuth code or configuration.');
      return;
    }
    try {
      const { accessToken, scope } = await exchangeGitHubCode(code, cfg);
      const userRes = await fetch('https://api.github.com/user', {
        headers: { Authorization: `Bearer ${accessToken}`, 'User-Agent': 'Sentinel' },
      });
      const ghUser = (await userRes.json()) as { login?: string };
      // Persist encrypted access token
      const jwt = req.query.state ? String(req.query.state) : '';
      const payload = JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url').toString('utf8')) as {
        orgId: string;
      };
      db.prepare(
        `INSERT OR REPLACE INTO github_connections (id, organization_id, github_login, encrypted_access_token, scopes, connected_at)
         VALUES (?, ?, ?, ?, ?, ?)`
      ).run(
        generateId('ghc'),
        payload.orgId,
        ghUser.login ?? 'github-user',
        encryptSecret(accessToken),
        scope,
        new Date().toISOString()
      );
      res.redirect('/integrations?github=connected');
    } catch (err) {
      res.status(500).send(`GitHub connection failed: ${err instanceof Error ? err.message : String(err)}`);
    }
  });

  app.get('/api/v1/integrations/github/repos', requireAuth, async (req, res) => {
    const conn = db
      .prepare('SELECT encrypted_access_token FROM github_connections WHERE organization_id = ?')
      .get(req.auth!.organizationId) as { encrypted_access_token: string } | undefined;
    if (!conn) {
      res.status(400).json({ error: 'GitHub is not connected for this organization.' });
      return;
    }
    try {
      const repos = await fetchGitHubRepos(decryptSecret(conn.encrypted_access_token));
      res.json({ repositories: repos });
    } catch (err) {
      res.status(502).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  app.post('/api/v1/webhooks/github', async (req, res) => {
    const secret = process.env.GITHUB_WEBHOOK_SECRET ?? '';
    const rawBody = (req as express.Request & { rawBody?: Buffer }).rawBody ?? Buffer.from('');
    if (secret) {
      const sig = req.headers['x-hub-signature-256'] as string | undefined;
      if (!verifyGitHubWebhookSignature(rawBody, sig, secret)) {
        res.status(401).json({ error: 'Invalid webhook signature' });
        return;
      }
    }

    const event = String(req.headers['x-github-event'] ?? '');
    if (event !== 'pull_request') {
      res.json({ ignored: true, event });
      return;
    }

    const action = req.body?.action;
    if (!['opened', 'synchronize', 'reopened'].includes(action)) {
      res.json({ ignored: true, action });
      return;
    }

    const repoFullName = String(req.body?.repository?.full_name ?? '');
    const prNumber = Number(req.body?.pull_request?.number ?? 0);
    const repoRow = db
      .prepare('SELECT * FROM repositories WHERE full_name = ? LIMIT 1')
      .get(repoFullName) as Record<string, unknown> | undefined;

    if (!repoRow) {
      res.status(202).json({ accepted: false, reason: 'Repository not registered in Sentinel' });
      return;
    }

    const orgId = String(repoRow.organization_id);
    const conn = db
      .prepare('SELECT encrypted_access_token FROM github_connections WHERE organization_id = ?')
      .get(orgId) as { encrypted_access_token: string } | undefined;

    if (!conn) {
      res.status(202).json({ accepted: false, reason: 'GitHub token not available for organization' });
      return;
    }

    try {
      const token = decryptSecret(conn.encrypted_access_token);
      const diffText = await fetchGitHubPullRequestDiff(token, repoFullName, prNumber);
      const analysis = await analyzePullRequest({
        prTitle: String(req.body.pull_request.title ?? `PR #${prNumber}`),
        diffText,
        aiProvider: getDefaultAiCredentials(db, orgId),
      });

      const reviewId = generateId('rev');
      const now = new Date().toISOString();
      db.prepare(
        `INSERT INTO pull_request_reviews (
          id, organization_id, repository_id, repository_name, pr_number, title, author,
          source_branch, target_branch, commit_sha, status, verdict,
          executive_summary, security_assessment, important_changes, risk_score,
          files, inline_comments, created_at, completed_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'completed', ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(
        reviewId,
        orgId,
        String(repoRow.id),
        repoFullName,
        prNumber,
        String(req.body.pull_request.title ?? `PR #${prNumber}`),
        String(req.body.pull_request.user?.login ?? 'unknown'),
        String(req.body.pull_request.head?.ref ?? 'head'),
        String(req.body.pull_request.base?.ref ?? 'main'),
        String(req.body.pull_request.head?.sha ?? ''),
        analysis.verdict,
        analysis.executiveSummary,
        analysis.securityAssessment,
        JSON.stringify(analysis.importantChanges),
        analysis.riskScore,
        JSON.stringify(analysis.files),
        JSON.stringify(analysis.inlineComments),
        now,
        now
      );

      await publishGitHubReview(
        token,
        repoFullName,
        prNumber,
        `## Sentinel Security Review\n\n**Verdict:** ${analysis.verdict}\n\n${analysis.executiveSummary}`,
        analysis.inlineComments.map((c) => ({
          path: c.filePath,
          line: c.line,
          body: `**[${c.severity.toUpperCase()}] ${c.title}**\n\n${c.body}`,
        }))
      );

      res.json({ reviewed: true, reviewId, findings: analysis.findings.length });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  // ---------------------------------------------------------------------------
  // STATIC FRONTEND SERVING (Production single-service deployment)
  // ---------------------------------------------------------------------------
  const __dirname = path.dirname(fileURLToPath(import.meta.url));
  const repoRoot = path.resolve(__dirname, '../../..');
  const webDist = path.join(repoRoot, 'apps/web/dist');
  const marketingDist = path.join(repoRoot, 'apps/marketing/dist');

  if (fsSync.existsSync(marketingDist)) {
    app.use('/marketing', express.static(marketingDist));
    app.get('/marketing/*', (_req, res) => {
      res.sendFile(path.join(marketingDist, 'index.html'));
    });
  }

  if (fsSync.existsSync(webDist)) {
    app.use(express.static(webDist));
    app.get('*', (req, res, next) => {
      if (req.path.startsWith('/api/')) return next();
      res.sendFile(path.join(webDist, 'index.html'));
    });
  }

  return { app, scanWorker };
}
