import { plural } from '../shared/format';
import { Finding, PackageMatch, Severity, SEVERITY_RANK, Target } from '../shared/models';

export const MAX_RESULTS_PER_GROUP = 5;

export interface SearchResult {
  kind: 'target' | 'advisory' | 'vulnerable-package' | 'installed-package';
  title: string;
  detail: string;
  severity?: Severity;
  os?: Target['os'];
  link: { path: string; query: Record<string, string> };
}

export interface SearchResultGroup {
  name: string;
  results: SearchResult[];
}

interface AdvisoryHits {
  severity: Severity;
  hosts: Set<string>;
}

interface PackageHits {
  hosts: Set<string>;
  findings: number;
}

export function containsTerm(text: string | null | undefined, term: string): boolean {
  if (!text) return false;
  return text.toLowerCase().includes(term);
}

export function targetResults(targets: Target[], term: string): SearchResult[] {
  const matches = targets.filter(
    (target) =>
      containsTerm(target.name, term) ||
      containsTerm(target.address, term) ||
      containsTerm(target.os?.pretty_name, term),
  );
  return matches.slice(0, MAX_RESULTS_PER_GROUP).map((target) => {
    const system = target.os?.pretty_name ?? 'Unknown system';
    return {
      kind: 'target',
      title: target.name,
      os: target.os,
      detail: `${target.address} · ${system}`,
      link: { path: `/targets/${target.id}`, query: {} },
    };
  });
}

function compareAdvisoryHits(a: AdvisoryHits, b: AdvisoryHits): number {
  const severityDifference = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
  if (severityDifference !== 0) return severityDifference;
  return b.hosts.size - a.hosts.size;
}

export function advisoryResults(findings: Finding[], term: string): SearchResult[] {
  const hitsById = new Map<string, AdvisoryHits>();
  for (const finding of findings) {
    const matchingIds = [finding.advisory_id, ...finding.cves].filter((id) =>
      containsTerm(id, term),
    );
    for (const id of matchingIds) {
      let hits = hitsById.get(id);
      if (!hits) {
        hits = { severity: finding.severity, hosts: new Set<string>() };
        hitsById.set(id, hits);
      }
      if (SEVERITY_RANK[finding.severity] > SEVERITY_RANK[hits.severity]) {
        hits.severity = finding.severity;
      }
      hits.hosts.add(finding.target_id);
    }
  }
  return [...hitsById]
    .sort(([, a], [, b]) => compareAdvisoryHits(a, b))
    .slice(0, MAX_RESULTS_PER_GROUP)
    .map(([id, hits]) => ({
      kind: 'advisory',
      title: id,
      severity: hits.severity,
      detail: plural(hits.hosts.size, 'host'),
      link: { path: '/findings', query: { q: id } },
    }));
}

export function vulnerablePackageResults(findings: Finding[], term: string): SearchResult[] {
  const hitsByPackage = new Map<string, PackageHits>();
  for (const finding of findings) {
    if (!containsTerm(finding.source_package, term)) continue;
    let hits = hitsByPackage.get(finding.source_package);
    if (!hits) {
      hits = { hosts: new Set<string>(), findings: 0 };
      hitsByPackage.set(finding.source_package, hits);
    }
    hits.hosts.add(finding.target_id);
    hits.findings++;
  }
  return [...hitsByPackage]
    .sort(([, a], [, b]) => b.findings - a.findings)
    .slice(0, MAX_RESULTS_PER_GROUP)
    .map(([name, hits]) => ({
      kind: 'vulnerable-package',
      title: name,
      detail: `${plural(hits.findings, 'finding')} · ${plural(hits.hosts.size, 'host')}`,
      link: { path: '/findings', query: { q: name } },
    }));
}

function linksToFindingsOfAllHosts(match: PackageMatch): boolean {
  const onSeveralHosts = match.targets.length > 1;
  const hasFindings = Boolean(match.severity);
  return onSeveralHosts && hasFindings;
}

function installedPackageLink(match: PackageMatch): SearchResult['link'] {
  if (linksToFindingsOfAllHosts(match)) {
    return { path: '/findings', query: { q: match.source_name } };
  }
  const firstTarget = match.targets[0];
  return { path: `/targets/${firstTarget.id}`, query: { q: match.name } };
}

function installedWhere(match: PackageMatch): string {
  if (match.targets.length === 1) return match.targets[0].name;
  return plural(match.targets.length, 'host');
}

export function installedPackageResults(matches: PackageMatch[]): SearchResult[] {
  return matches.map((match) => ({
    kind: 'installed-package',
    title: match.name,
    severity: match.severity ?? undefined,
    detail: `${match.version} · ${installedWhere(match)}`,
    link: installedPackageLink(match),
  }));
}
