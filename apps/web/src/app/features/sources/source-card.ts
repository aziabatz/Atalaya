import { DatePipe, DecimalPipe } from '@angular/common';
import { Component, computed, input, output } from '@angular/core';
import { ClrIcon } from '@clr/angular/icon';
import { inputValue } from '../../shared/dom-events';
import { intervalText } from '../../shared/format';
import { Source, SourceUpdate } from '../../shared/models';
import { HOURS_PER_WEEK } from '../../shared/time-units';

const SYNC_INTERVALS_IN_HOURS = [1, 6, 12, 24, HOURS_PER_WEEK];

@Component({
  selector: '[app-source-card]',
  imports: [ClrIcon, DatePipe, DecimalPipe],
  templateUrl: './source-card.html',
  styleUrl: './source-card.css',
})
export class SourceCard {
  readonly source = input.required<Source>();
  readonly saving = input(false);
  readonly syncing = input(false);
  readonly update = output<SourceUpdate>();
  readonly sync = output<void>();

  protected readonly intervals = SYNC_INTERVALS_IN_HOURS;
  protected readonly intervalText = intervalText;

  protected readonly subscriptionText = computed(() =>
    this.source().enabled ? 'Subscribed' : 'Not subscribed',
  );
  protected readonly settingsLocked = computed(() => !this.source().enabled || this.saving());
  protected readonly canSync = computed(() => this.source().enabled && !this.syncing());
  protected readonly feedVersionLabel = computed(() =>
    this.source().id === 'epss' ? 'scores of' : 'version',
  );

  protected ecosystemId(ecosystem: string): string {
    return `${this.source().id}-${ecosystem}`;
  }

  protected toggleEnabled(): void {
    this.update.emit({ enabled: !this.source().enabled });
  }

  protected toggleEcosystem(ecosystem: string): void {
    const current = this.source().ecosystems;
    if (current.includes(ecosystem)) {
      this.update.emit({ ecosystems: current.filter((item) => item !== ecosystem) });
    } else {
      this.update.emit({ ecosystems: [...current, ecosystem] });
    }
  }

  protected setInterval(event: Event): void {
    this.update.emit({ interval_hours: Number(inputValue(event)) });
  }
}
