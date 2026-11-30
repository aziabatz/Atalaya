import { DatePipe, DecimalPipe } from '@angular/common';
import { HttpClient, httpResource } from '@angular/common/http';
import { Component, computed, inject, input, signal } from '@angular/core';
import { ClrDatagridComparatorInterface, ClrDatagridModule } from '@clr/angular/data/datagrid';
import { ClrIcon } from '@clr/angular/icon';
import { ClrDropdownModule } from '@clr/angular/popover/dropdown';
import { firstValueFrom } from 'rxjs';
import { Router, RouterLink } from '@angular/router';
import { Group, Target, severityWeight } from '../../shared/models';
import { loadedItems } from '../../shared/resource';
import { inputValue } from '../../shared/dom-events';
import { OsIcon } from '../../shared/os-icon';
import { SeveritySummary } from '../../shared/severity-summary';
import { hasBeenMatched, NO_ADVISORY_DATA_TEXT } from '../../shared/target-matching';
import { AddTarget } from './add-target';
import { EditTarget } from './edit-target';

type MembershipChange = 'add' | 'remove';

const DEFAULT_SSH_PORT = 22;

class TargetFindingsComparator implements ClrDatagridComparatorInterface<Target> {
  compare(a: Target, b: Target): number {
    return severityWeight(a.findings) - severityWeight(b.findings);
  }
}

@Component({
  selector: 'app-target-list',
  imports: [
    AddTarget,
    ClrDatagridModule,
    ClrDropdownModule,
    ClrIcon,
    DatePipe,
    DecimalPipe,
    EditTarget,
    OsIcon,
    RouterLink,
    SeveritySummary,
  ],
  templateUrl: './target-list.html',
  styleUrl: './target-list.css',
})
export class TargetList {
  private readonly http = inject(HttpClient);
  private readonly router = inject(Router);

  protected readonly inputValue = inputValue;
  protected readonly hasBeenMatched = hasBeenMatched;
  protected readonly noAdvisoryDataText = NO_ADVISORY_DATA_TEXT;
  protected readonly findingsComparator = new TargetFindingsComparator();

  readonly group = input<string>();

  protected readonly targets = httpResource<Target[]>(() => {
    const group = this.group();
    return { url: '/api/targets', params: group ? { group_id: group } : undefined };
  });
  protected readonly list = computed(() => loadedItems(this.targets));
  protected readonly groups = httpResource<Group[]>(() => '/api/groups');
  protected readonly groupList = computed(() => loadedItems(this.groups));
  private readonly groupNamesById = computed(
    () => new Map(this.groupList().map((group) => [group.id, group.name])),
  );
  protected readonly membershipActions: { change: MembershipChange; text: string }[] = [
    { change: 'add', text: 'Add to group' },
    { change: 'remove', text: 'Remove from group' },
  ];
  protected readonly selected = signal<Target[]>([]);
  protected readonly scanning = signal<ReadonlySet<string>>(new Set());
  protected readonly adding = signal(false);
  protected readonly editing = signal<Target | null>(null);
  protected readonly confirmDelete = signal<string | null>(null);

  protected readonly selectionText = computed(() => {
    const count = this.selected().length;
    if (count) return `${count} selected`;
    return 'Select targets to scan them in bulk';
  });
  protected readonly emptyText = computed(() => {
    if (this.group()) return 'No targets in this group.';
    return 'No targets yet. Add a host to get started.';
  });

  protected connectionText(target: Target): string {
    const connection = `${target.user}@${target.address}`;
    if (target.port === DEFAULT_SSH_PORT) return connection;
    return `${connection}:${target.port}`;
  }

  protected groupNamesText(target: Target): string {
    return target.group_ids
      .map((id) => this.groupNamesById().get(id))
      .filter((name) => name !== undefined)
      .join(', ');
  }

  protected familyText(os: NonNullable<Target['os']>): string {
    const related = os.id_like.join(', ') || '—';
    return `${os.id} (${related})`;
  }

  protected async remove(target: Target): Promise<void> {
    if (this.confirmDelete() !== target.id) {
      this.confirmDelete.set(target.id);
      return;
    }
    this.confirmDelete.set(null);
    await firstValueFrom(this.http.delete(`/api/targets/${target.id}`));
    this.selected.update((selected) => selected.filter((item) => item.id !== target.id));
    this.targets.reload();
  }

  protected exportUrl(kind: 'targets' | 'packages'): string {
    const group = this.group();
    const query = group ? `?${new URLSearchParams({ group_id: group })}` : '';
    return `/api/export/${kind}.csv${query}`;
  }

  protected filterGroup(id: string): void {
    this.selected.set([]);
    this.router.navigate([], { queryParams: { group: id || null }, queryParamsHandling: 'merge' });
  }

  protected async changeMembership(group: Group, change: MembershipChange): Promise<void> {
    const ids = this.selected().map((target) => target.id);
    const body = change === 'add' ? { add: ids } : { remove: ids };
    await firstValueFrom(this.http.patch(`/api/groups/${group.id}/targets`, body));
    this.selected.set([]);
    this.targets.reload();
    this.groups.reload();
  }

  protected async scan(targets: Target[]): Promise<void> {
    this.scanning.set(new Set(targets.map((target) => target.id)));
    await Promise.allSettled(targets.map((target) => this.scanOne(target)));
    this.scanning.set(new Set());
    this.targets.reload();
  }

  private async scanOne(target: Target): Promise<void> {
    await firstValueFrom(this.http.post(`/api/targets/${target.id}/scan`, {}));
    this.scanning.update((scanningIds) => {
      const remaining = new Set(scanningIds);
      remaining.delete(target.id);
      return remaining;
    });
  }
}
