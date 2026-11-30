import { DecimalPipe } from '@angular/common';
import { httpResource } from '@angular/common/http';
import { Component, computed, inject } from '@angular/core';
import { RouterLink } from '@angular/router';
import { OsIconsSetting } from '../../core/os-icons-setting';
import {
  compareRiskiestFirst,
  countBySeverity,
  Finding,
  isActive,
  Scan,
  Severity,
  severityWeight,
  Target,
} from '../../shared/models';
import { OsIcon } from '../../shared/os-icon';
import { loadedItems } from '../../shared/resource';
import { DAY_MS } from '../../shared/time-units';
import { LatestScansCard } from './latest-scans-card';
import { RiskiestTargetsCard } from './riskiest-targets-card';
import { SeverityBreakdownCard } from './severity-breakdown-card';
import { TrendCard } from './trend-card';
import { UrgentFindingsCard } from './urgent-findings-card';

const URGENT_SEVERITIES: readonly Severity[] = ['critical', 'high'];
const MAX_SYSTEMS = 4;
const MAX_URGENT_FINDINGS = 8;
const MAX_RISKIEST_TARGETS = 5;
const MAX_RECENT_SCANS = 6;

interface SystemGroup {
  id: string;
  name: string;
  os: Target['os'];
  count: number;
}

function groupBySystem(targets: Target[]): SystemGroup[] {
  const groups = new Map<string, SystemGroup>();
  for (const target of targets) {
    if (!target.os) continue;
    let group = groups.get(target.os.id);
    if (!group) {
      group = {
        id: target.os.id,
        name: target.os.pretty_name ?? target.os.id,
        os: target.os,
        count: 0,
      };
      groups.set(target.os.id, group);
    }
    group.count++;
  }
  return [...groups.values()].sort((a, b) => b.count - a.count);
}

function hasUrgentSeverity(finding: Finding): boolean {
  return URGENT_SEVERITIES.includes(finding.severity);
}

function compareWorstSeverityCountsFirst(a: Target, b: Target): number {
  return severityWeight(b.findings) - severityWeight(a.findings);
}

@Component({
  selector: 'app-dashboard',
  imports: [
    DecimalPipe,
    LatestScansCard,
    OsIcon,
    RiskiestTargetsCard,
    RouterLink,
    SeverityBreakdownCard,
    TrendCard,
    UrgentFindingsCard,
  ],
  templateUrl: './dashboard.html',
  styleUrl: './dashboard.css',
})
export class Dashboard {
  protected readonly osIcons = inject(OsIconsSetting);

  private readonly targets = httpResource<Target[]>(() => '/api/targets');
  private readonly findings = httpResource<Finding[]>(() => '/api/findings');
  private readonly scans = httpResource<Scan[]>(() => '/api/scans');

  protected readonly targetList = computed(() => loadedItems(this.targets));
  private readonly findingList = computed(() => loadedItems(this.findings));
  private readonly scanList = computed(() => loadedItems(this.scans));

  private readonly systemGroups = computed(() => groupBySystem(this.targetList()));
  protected readonly systems = computed(() => this.systemGroups().slice(0, MAX_SYSTEMS));
  protected readonly otherSystems = computed(() =>
    Math.max(0, this.systemGroups().length - MAX_SYSTEMS),
  );

  protected readonly unscanned = computed(
    () => this.targetList().filter((target) => !target.last_scan).length,
  );
  protected readonly packageCount = computed(() => {
    let packages = 0;
    for (const target of this.targetList()) packages += target.packages ?? 0;
    return packages;
  });

  protected readonly active = computed(() => this.findingList().filter(isActive));
  protected readonly withFix = computed(
    () => this.active().filter((finding) => finding.fixed_version).length,
  );
  protected readonly cveCount = computed(
    () => new Set(this.active().flatMap((finding) => finding.cves)).size,
  );
  protected readonly bySeverity = computed(() => countBySeverity(this.active()));
  protected readonly kevCount = computed(() => this.active().filter((finding) => finding.kev).length);
  protected readonly urgentFindings = computed(() =>
    this.active()
      .filter(hasUrgentSeverity)
      .sort(compareRiskiestFirst)
      .slice(0, MAX_URGENT_FINDINGS),
  );

  protected readonly fixedLastWeek = computed(() => this.fixedWithin(7).length);
  protected readonly meanDaysToFix = computed(() => {
    const fixed = this.fixedWithin(30);
    if (!fixed.length) return null;
    let totalMs = 0;
    for (const finding of fixed) {
      totalMs += Date.parse(finding.fixed_at!) - Date.parse(finding.detected);
    }
    return totalMs / fixed.length / DAY_MS;
  });

  protected readonly riskiestTargets = computed(() =>
    [...this.targetList()]
      .sort(compareWorstSeverityCountsFirst)
      .slice(0, MAX_RISKIEST_TARGETS),
  );
  protected readonly recentScans = computed(() => this.scanList().slice(0, MAX_RECENT_SCANS));
  protected readonly failedScans = computed(() => {
    const since = Date.now() - DAY_MS;
    return this.scanList().filter(
      (scan) => scan.status === 'error' && Date.parse(scan.started) > since,
    ).length;
  });

  protected systemTitle(system: SystemGroup): string {
    return `${system.count} × ${system.name}`;
  }

  private fixedWithin(days: number): Finding[] {
    const since = Date.now() - days * DAY_MS;
    return this.findingList().filter(
      (finding) =>
        finding.status === 'fixed' && finding.fixed_at && Date.parse(finding.fixed_at) >= since,
    );
  }
}
