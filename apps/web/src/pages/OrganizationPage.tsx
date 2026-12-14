import type { AuditLogEntry, Organization, OrganizationMember, UsageSummary } from '@sentinel/types';
import { useEffect, useState } from 'react';
import { apiFetch } from '../lib/api';

export function OrganizationPage() {
  const [org, setOrg] = useState<Organization | null>(null);
  const [members, setMembers] = useState<OrganizationMember[]>([]);
  const [usage, setUsage] = useState<UsageSummary | null>(null);
  const [logs, setLogs] = useState<AuditLogEntry[]>([]);

  useEffect(() => {
    Promise.all([
      apiFetch<{
        organization: Organization;
        members: OrganizationMember[];
        usage: UsageSummary;
      }>('/api/v1/organization'),
      apiFetch<{ logs: AuditLogEntry[] }>('/api/v1/organization/audit-logs'),
    ]).then(([orgRes, logRes]) => {
      setOrg(orgRes.organization);
      setMembers(orgRes.members);
      setUsage(orgRes.usage);
      setLogs(logRes.logs);
    });
  }, []);

  if (!org || !usage) {
    return <div className="s-panel s-panel-body">Loading organization details...</div>;
  }

  return (
    <div className="stack-md">
      <div className="row-between">
        <div>
          <h2 style={{ margin: 0, fontSize: 16 }}>{org.name}</h2>
          <p className="mono" style={{ margin: '2px 0 0', color: 'var(--text-muted)', fontSize: 12 }}>
            slug: {org.slug} · plan: {org.plan.toUpperCase()}
          </p>
        </div>
        <span className="s-badge s-badge-accent">{usage.plan} plan</span>
      </div>

      {/* Usage & Plan Quotas */}
      <div className="s-kpi-grid">
        <div className="s-kpi-card">
          <div className="s-kpi-label">Repositories</div>
          <div className="s-kpi-value">
            {usage.repositoriesUsed} / {usage.limits.maxRepositories}
          </div>
          <div className="s-kpi-sub">Connected repositories</div>
        </div>
        <div className="s-kpi-card">
          <div className="s-kpi-label">Scans (This Month)</div>
          <div className="s-kpi-value">
            {usage.scansThisMonth} / {usage.limits.maxScansPerMonth}
          </div>
          <div className="s-kpi-sub">Automated &amp; manual scans</div>
        </div>
        <div className="s-kpi-card">
          <div className="s-kpi-label">PR Reviews (This Month)</div>
          <div className="s-kpi-value">
            {usage.aiReviewsThisMonth} / {usage.limits.maxAiReviewsPerMonth}
          </div>
          <div className="s-kpi-sub">Pull request analyses</div>
        </div>
        <div className="s-kpi-card">
          <div className="s-kpi-label">Team Members</div>
          <div className="s-kpi-value">
            {usage.teamMembersUsed} / {usage.limits.maxTeamMembers}
          </div>
          <div className="s-kpi-sub">RBAC seats active</div>
        </div>
      </div>

      <div className="grid-2" style={{ alignItems: 'start' }}>
        <div className="s-panel">
          <div className="s-panel-header">
            <span className="s-panel-title">Team Members ({members.length})</span>
          </div>
          <div className="s-table-wrap">
            <table className="s-table">
              <thead>
                <tr>
                  <th>Member</th>
                  <th>Role</th>
                  <th>Joined</th>
                </tr>
              </thead>
              <tbody>
                {members.map((m) => (
                  <tr key={m.userId}>
                    <td>
                      <div style={{ fontWeight: 500 }}>{m.name}</div>
                      <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>{m.email}</div>
                    </td>
                    <td>
                      <span className="s-badge">{m.role}</span>
                    </td>
                    <td className="mono" style={{ fontSize: 12 }}>
                      {new Date(m.joinedAt).toLocaleDateString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="s-panel">
          <div className="s-panel-header">
            <span className="s-panel-title">Security Audit Log</span>
          </div>
          <div className="s-table-wrap">
            <table className="s-table">
              <thead>
                <tr>
                  <th>Action</th>
                  <th>Actor</th>
                  <th>Timestamp</th>
                </tr>
              </thead>
              <tbody>
                {logs.slice(0, 15).map((l) => (
                  <tr key={l.id}>
                    <td className="mono" style={{ fontSize: 12 }}>
                      {l.action}
                    </td>
                    <td style={{ fontSize: 12 }}>{l.userEmail ?? 'system'}</td>
                    <td className="mono" style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                      {new Date(l.createdAt).toLocaleString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}
