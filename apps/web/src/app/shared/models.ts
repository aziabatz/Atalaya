export type Severity = 'critical' | 'high' | 'medium' | 'low';

export interface SeverityCount {
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export type FindingStatus = 'open' | 'acknowledged' | 'ignored' | 'fixed';

export function isActive(finding: { status: FindingStatus }): boolean {
  return finding.status === 'open' || finding.status === 'acknowledged';
}

export interface FindingHistoryEntry {
  time: string;
  from_status: FindingStatus | null;
  to_status: FindingStatus;
  comment: string | null;
  until: string | null;
  automatic: boolean;
}

export const SEVERITY_LABELS: Record<Severity, string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
};

const NOT_MATCHED_SORT_WEIGHT = -1;
const CRITICAL_SORT_WEIGHT = 1_000_000;
const HIGH_SORT_WEIGHT = 10_000;
const MEDIUM_SORT_WEIGHT = 100;
const LOW_SORT_WEIGHT = 1;

export function severityWeight(counts: SeverityCount | null): number {
  if (!counts) return NOT_MATCHED_SORT_WEIGHT;
  return (
    counts.critical * CRITICAL_SORT_WEIGHT +
    counts.high * HIGH_SORT_WEIGHT +
    counts.medium * MEDIUM_SORT_WEIGHT +
    counts.low * LOW_SORT_WEIGHT
  );
}

export interface Source {
  id: 'osv' | 'kev' | 'epss';
  name: string;
  description: string;
  url: string;
  available_ecosystems: string[];
  enabled: boolean;
  ecosystems: string[];
  interval_hours: number;
  last_sync: string | null;
  last_status: 'ok' | 'error' | null;
  last_error: string | null;
  records: number | null;
  feed_version?: string | null;
}

export type SourceUpdate = Partial<Pick<Source, 'enabled' | 'ecosystems' | 'interval_hours'>>;

export interface Target {
  id: string;
  name: string;
  address: string;
  port: number;
  user: string;
  host_key_fingerprint: string;
  os: { id: string; id_like: string[]; version_id: string | null; pretty_name: string | null } | null;
  packages: number | null;
  last_scan: string | null;
  last_status: 'ok' | 'error' | null;
  last_error: string | null;
  findings: SeverityCount | null;
  group_ids: string[];
  compose_paths: string[];
  containers: number | null;
  compose_issues: { path: string; error: string }[];
}

export type ContainerFlag = 'latest' | 'no-tag' | 'no-digest' | 'unresolved';

export interface Container {
  compose_file: string;
  project: string;
  service: string;
  image: string | null;
  registry: string | null;
  repository: string | null;
  tag: string | null;
  digest: string | null;
  built_locally: boolean;
  flags: ContainerFlag[];
  scanned_at: string;
}

export interface Group {
  id: string;
  name: string;
  description: string | null;
  targets: number;
}

export interface FindingKev {
  date_added: string;
  due_date: string | null;
  ransomware: boolean;
}

export interface FindingEpss {
  score: number;
  percentile: number;
}

export const SEVERITIES: readonly Severity[] = ['critical', 'high', 'medium', 'low'];

export const SEVERITY_RANK: Record<Severity, number> = { critical: 3, high: 2, medium: 1, low: 0 };

export function countBySeverity(items: readonly { severity: Severity }[]): SeverityCount {
  const counts: SeverityCount = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const item of items) counts[item.severity]++;
  return counts;
}

type RiskFields = Pick<Finding, 'kev' | 'epss' | 'severity'>;

export function epssScore(finding: Pick<Finding, 'epss'>): number {
  return finding.epss ? finding.epss.score : -1;
}

export function compareAscendingRisk(a: RiskFields, b: RiskFields): number {
  const aInKev = a.kev ? 1 : 0;
  const bInKev = b.kev ? 1 : 0;
  if (aInKev !== bInKev) return aInKev - bInKev;
  const epssDifference = epssScore(a) - epssScore(b);
  if (epssDifference !== 0) return epssDifference;
  return SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity];
}

export function compareRiskiestFirst(a: RiskFields, b: RiskFields): number {
  return compareAscendingRisk(b, a);
}

export interface Finding {
  id: string;
  target_id: string;
  target_name: string;
  advisory_id: string;
  summary: string;
  cves: string[];
  severity: Severity;
  ecosystem: string;
  source_package: string;
  installed: string;
  fixed_version: string | null;
  published: string | null;
  status: FindingStatus;
  detected: string;
  comment?: string | null;
  until?: string | null;
  fixed_at?: string | null;
  history?: FindingHistoryEntry[];
  kev?: FindingKev | null;
  epss?: FindingEpss | null;
}

export interface Scan {
  id: string;
  target_id: string;
  target_name: string;
  started: string;
  finished: string;
  status: 'ok' | 'error';
  packages: number | null;
  error: string | null;
}

interface FindingCount {
  findings: number;
  severity: Severity | null;
}

export interface TargetPackage extends FindingCount {
  name: string;
  version: string;
  arch: string;
  source_name: string;
  source_version: string;
  ecosystem: string;
  purl: string;
}

export interface PackageMatch extends FindingCount {
  name: string;
  version: string;
  source_name: string;
  ecosystem: string;
  targets: (FindingCount & { id: string; name: string })[];
}

export interface TrendPoint {
  date: string;
  time: string;
  findings: SeverityCount;
  kev: number;
  targets: number;
  packages: number;
  fixed: number;
}
