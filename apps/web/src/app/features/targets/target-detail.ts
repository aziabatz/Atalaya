import { HttpClient, HttpErrorResponse, httpResource } from '@angular/common/http';
import { Component, computed, effect, inject, input, linkedSignal, signal } from '@angular/core';
import { Title } from '@angular/platform-browser';
import { RouterLink } from '@angular/router';
import { ClrIcon } from '@clr/angular/icon';
import { ClrTabsModule } from '@clr/angular/layout/tabs';
import { ClrDropdownModule } from '@clr/angular/popover/dropdown';
import { firstValueFrom } from 'rxjs';
import {
  Container,
  Finding,
  Group,
  Scan,
  Target,
  TargetPackage,
  isActive,
} from '../../shared/models';
import { OsIcon } from '../../shared/os-icon';
import { loadedItems } from '../../shared/resource';
import { ComposePaths } from './compose-paths';
import { EditTarget } from './edit-target';
import { TargetContainersTab } from './target-containers-tab';
import { TargetFacts } from './target-facts';
import { TargetFindingsTab } from './target-findings-tab';
import { PackageFilter, TargetPackagesTab } from './target-packages-tab';
import { TargetScansTab } from './target-scans-tab';

type Tab = 'packages' | 'findings' | 'containers' | 'scans';

const TABS: readonly Tab[] = ['packages', 'findings', 'containers', 'scans'];

function isTab(value: string | undefined): value is Tab {
  return TABS.includes(value as Tab);
}

@Component({
  selector: 'app-target-detail',
  imports: [
    ClrDropdownModule,
    ClrIcon,
    ClrTabsModule,
    ComposePaths,
    EditTarget,
    OsIcon,
    RouterLink,
    TargetContainersTab,
    TargetFacts,
    TargetFindingsTab,
    TargetPackagesTab,
    TargetScansTab,
  ],
  templateUrl: './target-detail.html',
  styleUrl: './target-detail.css',
})
export class TargetDetail {
  private readonly http = inject(HttpClient);
  private readonly title = inject(Title);

  readonly id = input.required<string>();
  readonly q = input<string>();
  readonly tab = input<string>();

  protected readonly initialTab = computed<Tab>(() => {
    const tab = this.tab();
    return isTab(tab) ? tab : 'packages';
  });
  protected readonly editing = signal<Target | null>(null);
  protected readonly editingCompose = signal<Target | null>(null);
  protected readonly packageSearch = linkedSignal(() => this.q() ?? '');
  protected readonly packageFilter = signal<PackageFilter>('all');
  protected readonly scanning = signal(false);
  protected readonly scanError = signal<string | null>(null);

  protected readonly target = httpResource<Target>(() => `/api/targets/${this.id()}`);
  protected readonly packages = httpResource<TargetPackage[]>(
    () => `/api/targets/${this.id()}/packages`,
  );
  protected readonly findings = httpResource<Finding[]>(() => ({
    url: '/api/findings',
    params: { target_id: this.id() },
  }));
  protected readonly scans = httpResource<Scan[]>(() => ({
    url: '/api/scans',
    params: { target_id: this.id() },
  }));
  protected readonly containers = httpResource<Container[]>(
    () => `/api/targets/${this.id()}/containers`,
  );
  private readonly groups = httpResource<Group[]>(() => '/api/groups');

  protected readonly loadErrorText = computed(() => {
    const error = this.target.error() as HttpErrorResponse | undefined;
    if (error?.status === 404) return 'This target does not exist.';
    return 'Could not load the target.';
  });

  protected readonly packageList = computed(() => loadedItems(this.packages));
  protected readonly activeFindings = computed(() => loadedItems(this.findings).filter(isActive));
  protected readonly scanList = computed(() => loadedItems(this.scans));
  protected readonly containerList = computed(() => loadedItems(this.containers));
  protected readonly targetGroups = computed(() => {
    if (!this.target.hasValue()) return [];
    const groupIds = this.target.value().group_ids;
    return loadedItems(this.groups).filter((group) => groupIds.includes(group.id));
  });

  constructor() {
    effect(() => {
      if (this.target.hasValue()) this.title.setTitle(`${this.target.value().name} · Atalaya`);
    });
  }

  protected exportUrl(kind: 'packages' | 'findings'): string {
    return `/api/export/${kind}.csv?${new URLSearchParams({ target_id: this.id() })}`;
  }

  protected async scan(target: Target): Promise<void> {
    this.scanning.set(true);
    this.scanError.set(null);
    try {
      const scan = await firstValueFrom(this.http.post<Scan>(`/api/targets/${target.id}/scan`, {}));
      if (scan.status === 'error') this.scanError.set(scan.error ?? 'The scan failed.');
    } catch {
      this.scanError.set('Could not start the scan.');
    } finally {
      this.scanning.set(false);
      this.reloadAll();
    }
  }

  private reloadAll(): void {
    this.target.reload();
    this.packages.reload();
    this.findings.reload();
    this.scans.reload();
    this.containers.reload();
  }
}
