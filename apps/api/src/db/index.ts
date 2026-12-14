import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const MIGRATIONS: Array<{ id: string; sql: string }> = [
  {
    id: '001_initial_schema',
    sql: `
      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        email TEXT NOT NULL UNIQUE,
        name TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        avatar_url TEXT,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS organizations (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        slug TEXT NOT NULL UNIQUE,
        plan TEXT NOT NULL DEFAULT 'free',
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS organization_members (
        organization_id TEXT NOT NULL,
        user_id TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'member',
        joined_at TEXT NOT NULL,
        PRIMARY KEY (organization_id, user_id),
        FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS repositories (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        provider TEXT NOT NULL,
        external_id TEXT,
        full_name TEXT NOT NULL,
        name TEXT NOT NULL,
        owner TEXT NOT NULL,
        default_branch TEXT NOT NULL DEFAULT 'main',
        local_path TEXT,
        clone_url TEXT,
        is_private INTEGER NOT NULL DEFAULT 1,
        auto_review_enabled INTEGER NOT NULL DEFAULT 1,
        scan_frequency TEXT NOT NULL DEFAULT 'manual',
        rules_config TEXT NOT NULL,
        last_scan_id TEXT,
        last_scan_at TEXT,
        last_scan_summary TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS scans (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        repository_id TEXT,
        repository_name TEXT,
        target_path TEXT,
        target_url TEXT,
        type TEXT NOT NULL,
        status TEXT NOT NULL,
        branch TEXT,
        commit_sha TEXT,
        progress INTEGER NOT NULL DEFAULT 0,
        files_scanned INTEGER NOT NULL DEFAULT 0,
        summary TEXT NOT NULL,
        logs TEXT NOT NULL,
        started_at TEXT NOT NULL,
        completed_at TEXT,
        error TEXT,
        triggered_by TEXT NOT NULL,
        FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS findings (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        scan_id TEXT,
        repository_id TEXT,
        review_id TEXT,
        rule_id TEXT NOT NULL,
        title TEXT NOT NULL,
        severity TEXT NOT NULL,
        confidence TEXT NOT NULL,
        category TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'open',
        dismiss_reason TEXT,
        cwe_id TEXT,
        owasp_category TEXT,
        cve_id TEXT,
        package_name TEXT,
        package_version TEXT,
        fixed_version TEXT,
        location TEXT NOT NULL,
        description TEXT NOT NULL,
        evidence TEXT NOT NULL,
        impact TEXT NOT NULL,
        remediation TEXT NOT NULL,
        suggested_patch TEXT,
        fingerprint TEXT NOT NULL,
        source TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_findings_org_status ON findings(organization_id, status);
      CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
      CREATE INDEX IF NOT EXISTS idx_findings_repo ON findings(repository_id);

      CREATE TABLE IF NOT EXISTS pull_request_reviews (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        repository_id TEXT NOT NULL,
        repository_name TEXT NOT NULL,
        pr_number INTEGER NOT NULL,
        title TEXT NOT NULL,
        author TEXT NOT NULL,
        source_branch TEXT NOT NULL,
        target_branch TEXT NOT NULL,
        commit_sha TEXT NOT NULL,
        status TEXT NOT NULL,
        verdict TEXT NOT NULL,
        executive_summary TEXT NOT NULL,
        security_assessment TEXT NOT NULL,
        important_changes TEXT NOT NULL,
        risk_score INTEGER NOT NULL DEFAULT 0,
        files TEXT NOT NULL,
        inline_comments TEXT NOT NULL,
        created_at TEXT NOT NULL,
        completed_at TEXT,
        FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS ai_providers (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        provider TEXT NOT NULL,
        name TEXT NOT NULL,
        endpoint TEXT NOT NULL,
        model TEXT NOT NULL,
        encrypted_api_key TEXT,
        max_context_tokens INTEGER NOT NULL DEFAULT 16000,
        is_default INTEGER NOT NULL DEFAULT 0,
        allow_cloud_source_upload INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS web_targets (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        domain TEXT NOT NULL,
        base_url TEXT NOT NULL,
        verification_method TEXT NOT NULL,
        verification_token TEXT NOT NULL,
        verified INTEGER NOT NULL DEFAULT 0,
        verified_at TEXT,
        active_testing_authorized INTEGER NOT NULL DEFAULT 0,
        allowlist_paths TEXT NOT NULL,
        rate_limit_rpm INTEGER NOT NULL DEFAULT 30,
        last_assessment_at TEXT,
        created_at TEXT NOT NULL,
        FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS github_connections (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL UNIQUE,
        github_login TEXT NOT NULL,
        encrypted_access_token TEXT NOT NULL,
        scopes TEXT NOT NULL,
        connected_at TEXT NOT NULL,
        FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS audit_logs (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        user_id TEXT,
        user_email TEXT,
        action TEXT NOT NULL,
        resource_type TEXT NOT NULL,
        resource_id TEXT,
        metadata TEXT,
        ip_address TEXT,
        created_at TEXT NOT NULL,
        FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE
      );
    `,
  },
];

export function createDatabase(dbPath?: string): DatabaseSync {
  const target = dbPath ?? process.env.SENTINEL_DB_PATH ?? './data/sentinel.db';
  if (target !== ':memory:') {
    fs.mkdirSync(path.dirname(target), { recursive: true });
  }
  const db = new DatabaseSync(target);
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec('PRAGMA foreign_keys = ON;');

  db.exec(`
    CREATE TABLE IF NOT EXISTS _migrations (
      id TEXT PRIMARY KEY,
      applied_at TEXT NOT NULL
    );
  `);

  for (const m of MIGRATIONS) {
    const existing = db.prepare('SELECT id FROM _migrations WHERE id = ?').get(m.id);
    if (!existing) {
      db.exec(m.sql);
      db.prepare('INSERT INTO _migrations (id, applied_at) VALUES (?, ?)').run(
        m.id,
        new Date().toISOString()
      );
    }
  }

  return db;
}
