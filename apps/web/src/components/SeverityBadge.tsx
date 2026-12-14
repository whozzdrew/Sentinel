import type { ReviewVerdict, Severity } from '@sentinel/types';

export function SeverityBadge({ severity }: { severity: Severity }) {
  return <span className={`s-badge s-badge-${severity}`}>{severity}</span>;
}

export function VerdictBadge({ verdict }: { verdict: ReviewVerdict }) {
  if (verdict === 'no_significant_issues') {
    return <span className="s-badge s-badge-success">No significant issues found</span>;
  }
  if (verdict === 'security_concerns') {
    return <span className="s-badge s-badge-medium">Security concerns identified</span>;
  }
  return <span className="s-badge s-badge-critical">Changes require attention</span>;
}
