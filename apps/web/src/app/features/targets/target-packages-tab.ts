import { Component, computed, input, model } from '@angular/core';
import { RouterLink } from '@angular/router';
import { ClrDatagridComparatorInterface, ClrDatagridModule } from '@clr/angular/data/datagrid';
import { inputValue } from '../../shared/dom-events';
import { Severity, SEVERITY_RANK, Target, TargetPackage } from '../../shared/models';
import { SeverityLabel } from '../../shared/severity-label';

export type PackageFilter = 'all' | 'vulnerable';

const NO_FINDINGS_SORT_WEIGHT = 0;
const SORT_WEIGHT_PER_SEVERITY_LEVEL = 1_000_000;

function findingsWeight(severity: Severity | null, findings: number): number {
  if (!severity) return NO_FINDINGS_SORT_WEIGHT;
  const severityLevelStartingAtOne = SEVERITY_RANK[severity] + 1;
  return severityLevelStartingAtOne * SORT_WEIGHT_PER_SEVERITY_LEVEL + findings;
}

class PackageFindingsComparator implements ClrDatagridComparatorInterface<TargetPackage> {
  compare(a: TargetPackage, b: TargetPackage): number {
    return findingsWeight(a.severity, a.findings) - findingsWeight(b.severity, b.findings);
  }
}

function matchesSearch(item: TargetPackage, term: string): boolean {
  const fields = [item.name, item.source_name, item.version];
  return fields.some((field) => field.toLowerCase().includes(term));
}

@Component({
  selector: 'app-target-packages-tab',
  imports: [ClrDatagridModule, RouterLink, SeverityLabel],
  templateUrl: './target-packages-tab.html',
  styleUrl: './target-packages-tab.css',
})
export class TargetPackagesTab {
  readonly target = input.required<Target>();
  readonly packages = input.required<TargetPackage[]>();
  readonly loading = input(false);
  readonly search = model('');
  readonly filter = model<PackageFilter>('all');

  protected readonly inputValue = inputValue;
  protected readonly packageFindingsComparator = new PackageFindingsComparator();
  protected readonly filters: { value: PackageFilter; text: string }[] = [
    { value: 'all', text: 'All' },
    { value: 'vulnerable', text: 'With findings' },
  ];

  private readonly searchedPackages = computed(() => {
    const term = this.search().trim().toLowerCase();
    if (!term) return this.packages();
    return this.packages().filter((item) => matchesSearch(item, term));
  });
  private readonly vulnerablePackages = computed(() =>
    this.searchedPackages().filter((item) => item.findings > 0),
  );

  protected readonly visiblePackages = computed(() => {
    if (this.filter() === 'vulnerable') return this.vulnerablePackages();
    return this.searchedPackages();
  });

  protected readonly countByFilter = computed<Record<PackageFilter, number>>(() => ({
    all: this.searchedPackages().length,
    vulnerable: this.vulnerablePackages().length,
  }));
}
