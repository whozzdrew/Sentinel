export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type Confidence = 'confirmed' | 'high' | 'medium' | 'low';

export type FindingCategory =
  | 'sast'
  | 'secret'
  | 'dependency'
  | 'config'
  | 'web'
  | 'ai_review';

export type FindingStatus =
  | 'open'
  | 'in_progress'
  | 'resolved'
  | 'dismissed'
  | 'fixed';

export type ScanType = 'full' | 'incremental' | 'scheduled' | 'manual' | 'pr' | 'web';

export type ScanStatus = 'queued' | 'running' | 'completed' | 'failed' | 'cancelled';

export type ReviewVerdict =
  | 'no_significant_issues'
  | 'security_concerns'
  | 'changes_require_attention';

export type OrganizationRole = 'owner' | 'admin' | 'member' | 'viewer';

export type PlanTier = 'free' | 'pro' | 'team' | 'enterprise';

export type AIProviderType = 'openai' | 'anthropic' | 'ollama' | 'openai_compatible';

export interface CodeLocation {
  filePath: string;
  startLine: number;
  endLine: number;
  startColumn?: number;
  endColumn?: number;
  snippet?: string;
}

export interface SuggestedPatch {
  id: string;
  findingId: string;
  filePath: string;
  originalCode: string;
  patchedCode: string;
  unifiedDiff: string;
  explanation: string;
  validated: boolean;
  validationNotes?: string;
  status: 'proposed' | 'approved' | 'applied' | 'rejected';
  createdAt: string;
}

export interface SecurityFinding {
  id: string;
  scanId?: string;
  repositoryId?: string;
  reviewId?: string;
  ruleId: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  category: FindingCategory;
  status: FindingStatus;
  dismissReason?: string;
  cweId?: string;
  owaspCategory?: string;
  cveId?: string;
  packageName?: string;
  packageVersion?: string;
  fixedVersion?: string;
  location: CodeLocation;
  description: string;
  evidence: string;
  impact: string;
  remediation: string;
  suggestedPatch?: SuggestedPatch;
  fingerprint: string;
  source: 'deterministic' | 'ai' | 'correlated';
  createdAt: string;
  updatedAt: string;
}

export interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  total: number;
}

export interface ScanLogEntry {
  timestamp: string;
  level: 'info' | 'warn' | 'error' | 'debug';
  stage: string;
  message: string;
}

export interface SecurityScan {
  id: string;
  organizationId: string;
  repositoryId?: string;
  repositoryName?: string;
  targetPath?: string;
  targetUrl?: string;
  type: ScanType;
  status: ScanStatus;
  branch?: string;
  commitSha?: string;
  progress: number;
  filesScanned: number;
  summary: SeverityCounts;
  logs: ScanLogEntry[];
  startedAt: string;
  completedAt?: string;
  error?: string;
  triggeredBy: string;
}

export interface DiffLine {
  type: 'context' | 'addition' | 'deletion';
  oldLineNumber?: number;
  newLineNumber?: number;
  content: string;
}

export interface DiffHunk {
  header: string;
  oldStart: number;
  oldLines: number;
  newStart: number;
  newLines: number;
  lines: DiffLine[];
}

export interface PullRequestFile {
  filePath: string;
  status: 'added' | 'modified' | 'removed' | 'renamed';
  additions: number;
  deletions: number;
  language?: string;
  hunks: DiffHunk[];
}

export interface InlineReviewComment {
  id: string;
  findingId?: string;
  filePath: string;
  line: number;
  severity: Severity;
  title: string;
  body: string;
  suggestedCode?: string;
  resolved: boolean;
  publishedToGitHub: boolean;
}

export interface PullRequestReview {
  id: string;
  organizationId: string;
  repositoryId: string;
  repositoryName: string;
  prNumber: number;
  title: string;
  author: string;
  sourceBranch: string;
  targetBranch: string;
  commitSha: string;
  status: 'pending' | 'analyzing' | 'completed' | 'failed';
  verdict: ReviewVerdict;
  executiveSummary: string;
  securityAssessment: string;
  importantChanges: string[];
  riskScore: number;
  files: PullRequestFile[];
  findings: SecurityFinding[];
  inlineComments: InlineReviewComment[];
  createdAt: string;
  completedAt?: string;
}

export interface Repository {
  id: string;
  organizationId: string;
  provider: 'github' | 'gitlab' | 'bitbucket' | 'local';
  externalId?: string;
  fullName: string;
  name: string;
  owner: string;
  defaultBranch: string;
  localPath?: string;
  cloneUrl?: string;
  isPrivate: boolean;
  autoReviewEnabled: boolean;
  scanFrequency: 'manual' | 'on_push' | 'daily' | 'weekly';
  rulesConfig: RepositoryRulesConfig;
  lastScanId?: string;
  lastScanAt?: string;
  lastScanSummary?: SeverityCounts;
  createdAt: string;
  updatedAt: string;
}

export interface RepositoryRulesConfig {
  enableSast: boolean;
  enableSecrets: boolean;
  enableDependencies: boolean;
  enableConfig: boolean;
  enableAiReview: boolean;
  failOnSeverity: Severity | 'none';
  ignoredPaths: string[];
}

export interface AIProviderConfig {
  id: string;
  organizationId?: string;
  provider: AIProviderType;
  name: string;
  endpoint: string;
  model: string;
  hasApiKey: boolean;
  maxContextTokens: number;
  isDefault: boolean;
  allowCloudSourceUpload: boolean;
  createdAt: string;
}

export interface WebAssessmentTarget {
  id: string;
  organizationId: string;
  domain: string;
  baseUrl: string;
  verificationMethod: 'dns_txt' | 'http_well_known';
  verificationToken: string;
  verified: boolean;
  verifiedAt?: string;
  activeTestingAuthorized: boolean;
  allowlistPaths: string[];
  rateLimitRpm: number;
  lastAssessmentAt?: string;
  createdAt: string;
}

export interface User {
  id: string;
  email: string;
  name: string;
  avatarUrl?: string;
  createdAt: string;
}

export interface Organization {
  id: string;
  name: string;
  slug: string;
  plan: PlanTier;
  createdAt: string;
}

export interface OrganizationMember {
  userId: string;
  email: string;
  name: string;
  role: OrganizationRole;
  joinedAt: string;
}

export interface PlanLimits {
  plan: PlanTier;
  maxRepositories: number;
  maxScansPerMonth: number;
  maxAiReviewsPerMonth: number;
  maxTeamMembers: number;
  pdfReports: boolean;
  continuousScanning: boolean;
  customPolicies: boolean;
}

export interface UsageSummary {
  plan: PlanTier;
  limits: PlanLimits;
  repositoriesUsed: number;
  scansThisMonth: number;
  aiReviewsThisMonth: number;
  teamMembersUsed: number;
}

export interface AuditLogEntry {
  id: string;
  organizationId: string;
  userId?: string;
  userEmail?: string;
  action: string;
  resourceType: string;
  resourceId?: string;
  metadata?: Record<string, unknown>;
  ipAddress?: string;
  createdAt: string;
}

export interface OverviewMetrics {
  securityPostureScore: number | null;
  connectedRepositories: number;
  activeProjects: number;
  totalFindings: number;
  openFindings: number;
  criticalVulnerabilities: number;
  highVulnerabilities: number;
  severityDistribution: SeverityCounts;
  recentScans: SecurityScan[];
  recentReviews: PullRequestReview[];
  vulnerabilityTrend: Array<{
    date: string;
    critical: number;
    high: number;
    medium: number;
    low: number;
  }>;
  recommendedActions: Array<{
    id: string;
    priority: Severity;
    title: string;
    description: string;
    actionType: 'review_finding' | 'connect_repo' | 'configure_ai' | 'run_scan' | 'verify_domain';
    targetId?: string;
  }>;
}

export interface AssistantMessage {
  id: string;
  role: 'user' | 'assistant' | 'system';
  content: string;
  provider?: string;
  model?: string;
  createdAt: string;
}

export const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

export const PLAN_LIMITS: Record<PlanTier, PlanLimits> = {
  free: {
    plan: 'free',
    maxRepositories: 3,
    maxScansPerMonth: 25,
    maxAiReviewsPerMonth: 10,
    maxTeamMembers: 1,
    pdfReports: false,
    continuousScanning: false,
    customPolicies: false,
  },
  pro: {
    plan: 'pro',
    maxRepositories: 25,
    maxScansPerMonth: 500,
    maxAiReviewsPerMonth: 200,
    maxTeamMembers: 5,
    pdfReports: true,
    continuousScanning: true,
    customPolicies: false,
  },
  team: {
    plan: 'team',
    maxRepositories: 100,
    maxScansPerMonth: 2500,
    maxAiReviewsPerMonth: 1000,
    maxTeamMembers: 25,
    pdfReports: true,
    continuousScanning: true,
    customPolicies: true,
  },
  enterprise: {
    plan: 'enterprise',
    maxRepositories: 10000,
    maxScansPerMonth: 100000,
    maxAiReviewsPerMonth: 50000,
    maxTeamMembers: 1000,
    pdfReports: true,
    continuousScanning: true,
    customPolicies: true,
  },
};
