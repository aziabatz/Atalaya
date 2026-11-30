import { DatePipe, PercentPipe } from '@angular/common';
import { HttpClient, httpResource } from '@angular/common/http';
import { Component, computed, inject, input, linkedSignal, signal } from '@angular/core';
import { Router, RouterLink } from '@angular/router';
import {
  ClrDatagridComparatorInterface,
  ClrDatagridModule,
  ClrDatagridSortOrder,
} from '@clr/angular/data/datagrid';
import { ClrIcon } from '@clr/angular/icon';
import { SeverityComparator } from '../../shared/comparators';
import { inputValue } from '../../shared/dom-events';
import { FINDING_STATUS_TEXT } from '../../shared/finding-status';
import { osvUrl } from '../../shared/format';
import { errorText } from '../../shared/http-error';
import {
  compareAscendingRisk,
  countBySeverity,
  epssScore,
  Finding,
  FindingStatus,
  Group,
  isActive,
  SEVERITIES,
  SEVERITY_LABELS,
} from '../../shared/models';
import { loadedItems } from '../../shared/resource';
import { SeverityLabel } from '../../shared/severity-label';
import { FindingDetail } from './finding-detail';
import { TriageDecision, TriageDialog, TriageRequest, TriageStatus } from './triage-dialog';

class AscendingRiskComparator implements ClrDatagridComparatorInterface<Finding> {
  compare(a: Finding, b: Finding): number {
    return compareAscendingRisk(a, b);
  }
}

class EpssComparator implements ClrDatagridComparatorInterface<Finding> {
  compare(a: Finding, b: Finding): number {
    return epssScore(a) - epssScore(b);
  }
}

type StatusFilter = 'active' | 'all' | FindingStatus;

interface StatusUpdate {
  status: FindingStatus;
  comment?: string | null;
  until?: string | null;
}

const STATUS_FILTERS: { value: StatusFilter; text: string }[] = [
  { value: 'active', text: 'Active' },
  { value: 'open', text: 'Open' },
  { value: 'acknowledged', text: 'Acknowledged' },
  { value: 'ignored', text: 'Ignored' },
  { value: 'fixed', text: 'Fixed' },
  { value: 'all', text: 'All' },
];

function matchesStatusFilter(finding: Finding, filter: StatusFilter): boolean {
  if (filter === 'all') return true;
  if (filter === 'active') return isActive(finding);
  return finding.status === filter;
}

function matchesSearch(finding: Finding, term: string): boolean {
  const fields = [
    finding.advisory_id,
    finding.source_package,
    finding.target_name,
    ...finding.cves,
  ];
  return fields.some((field) => field.toLowerCase().includes(term));
}

@Component({
  selector: 'app-finding-list',
  imports: [
    ClrDatagridModule,
    ClrIcon,
    DatePipe,
    FindingDetail,
    PercentPipe,
    RouterLink,
    SeverityLabel,
    TriageDialog,
  ],
  templateUrl: './finding-list.html',
  styleUrl: './finding-list.css',
})
export class FindingList {
  private readonly http = inject(HttpClient);
  private readonly router = inject(Router);

  readonly target = input<string>();
  readonly q = input<string>();
  readonly group = input<string>();

  protected readonly inputValue = inputValue;
  protected readonly osvUrl = osvUrl;
  protected readonly statusText = FINDING_STATUS_TEXT;
  protected readonly labels = SEVERITY_LABELS;
  protected readonly severities = SEVERITIES;
  protected readonly filters = STATUS_FILTERS;
  protected readonly descending = ClrDatagridSortOrder.DESC;
  protected readonly severityComparator = new SeverityComparator();
  protected readonly ascendingRiskComparator = new AscendingRiskComparator();
  protected readonly epssComparator = new EpssComparator();

  protected readonly kevOnly = signal(false);
  protected readonly filter = signal<StatusFilter>('active');
  protected readonly search = linkedSignal(() => this.q() ?? '');
  protected readonly selected = linkedSignal<StatusFilter, Finding[]>({
    source: this.filter,
    computation: () => [],
  });
  protected readonly triage = signal<TriageRequest | null>(null);
  protected readonly busy = signal(false);
  protected readonly triageError = signal<string | null>(null);
  protected readonly actionError = signal<string | null>(null);

  private readonly groups = httpResource<Group[]>(() => '/api/groups');
  protected readonly groupList = computed(() => loadedItems(this.groups));

  protected readonly findings = httpResource<Finding[]>(() => {
    const params: Record<string, string> = {};
    const target = this.target();
    const group = this.group();
    if (target) params['target_id'] = target;
    if (group) params['group_id'] = group;
    return { url: '/api/findings', params };
  });

  protected readonly nothingFound = computed(
    () => this.findings.hasValue() && this.findings.value().length === 0,
  );

  protected readonly exportUrl = computed(() => {
    const params = new URLSearchParams();
    const target = this.target();
    const group = this.group();
    const filter = this.filter();
    const term = this.search().trim();
    if (target) params.set('target_id', target);
    if (group) params.set('group_id', group);
    if (filter !== 'all') params.set('status', filter);
    if (term) params.set('q', term);
    if (this.kevOnly()) params.set('kev', 'true');
    const query = params.toString();
    if (!query) return '/api/export/findings.csv';
    return `/api/export/findings.csv?${query}`;
  });

  private readonly searchedFindings = computed(() => {
    let findings = loadedItems(this.findings);
    if (this.kevOnly()) findings = findings.filter((finding) => finding.kev);
    const term = this.search().trim().toLowerCase();
    if (!term) return findings;
    return findings.filter((finding) => matchesSearch(finding, term));
  });

  protected readonly visible = computed(() => this.withStatus(this.filter()));
  protected readonly bySeverity = computed(() => countBySeverity(this.visible()));
  protected readonly cveCount = computed(
    () => new Set(this.visible().flatMap((finding) => finding.cves)).size,
  );
  protected readonly kevCount = computed(
    () => this.visible().filter((finding) => finding.kev).length,
  );

  protected readonly countByFilter = computed(() => {
    const counts = {} as Record<StatusFilter, number>;
    for (const option of STATUS_FILTERS) counts[option.value] = this.withStatus(option.value).length;
    return counts;
  });

  protected readonly selectionText = computed(() => {
    const count = this.selected().length;
    if (count) return `${count} selected`;
    return 'Select findings to triage them in bulk';
  });

  protected kevTitle(finding: Finding): string {
    if (!finding.kev) return '';
    let title = `Known exploited (CISA KEV) since ${finding.kev.date_added}`;
    if (finding.kev.ransomware) title += ', used by ransomware';
    return title;
  }

  protected filterGroup(id: string): void {
    this.router.navigate([], { queryParams: { group: id || null }, queryParamsHandling: 'merge' });
  }

  protected openTriage(status: TriageStatus, findings: Finding[]): void {
    this.triageError.set(null);
    this.triage.set({ status, findings });
  }

  protected saveTriage(decision: TriageDecision): void {
    const triage = this.triage();
    if (!triage) return;
    this.updateStatus(triage.findings, { status: triage.status, ...decision });
  }

  protected reopen(findings: Finding[]): void {
    this.updateStatus(findings, { status: 'open' });
  }

  private updateStatus(findings: Finding[], update: StatusUpdate): void {
    this.busy.set(true);
    this.actionError.set(null);
    const ids = findings.map((finding) => finding.id);
    this.http.patch<Finding[]>('/api/findings', { ids, ...update }).subscribe({
      next: (saved) => {
        this.replaceFindings(saved);
        this.selected.set([]);
        this.triage.set(null);
        this.busy.set(false);
      },
      error: (error) => {
        const message = errorText(error, 'Could not update the findings.');
        if (this.triage()) this.triageError.set(message);
        else this.actionError.set(message);
        this.busy.set(false);
      },
    });
  }

  private replaceFindings(saved: Finding[]): void {
    const savedById = new Map(saved.map((finding) => [finding.id, finding]));
    this.findings.value.update((findings) =>
      findings?.map((finding) => savedById.get(finding.id) ?? finding),
    );
  }

  private withStatus(filter: StatusFilter): Finding[] {
    return this.searchedFindings().filter((finding) => matchesStatusFilter(finding, filter));
  }
}
