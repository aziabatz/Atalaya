import { Component, computed, input, linkedSignal, model, output } from '@angular/core';
import { ClrIcon } from '@clr/angular/icon';
import { ClrModalModule } from '@clr/angular/modal';
import { inputValue } from '../../shared/dom-events';
import { Finding } from '../../shared/models';

export type TriageStatus = 'acknowledged' | 'ignored';

export interface TriageRequest {
  status: TriageStatus;
  findings: Finding[];
}

export interface TriageDecision {
  comment: string | null;
  until: string | null;
}

function todayAsDateInput(): string {
  const now = new Date();
  const month = String(now.getMonth() + 1).padStart(2, '0');
  const day = String(now.getDate()).padStart(2, '0');
  return `${now.getFullYear()}-${month}-${day}`;
}

function endOfDayIso(date: string): string {
  return new Date(`${date}T23:59:59`).toISOString();
}

@Component({
  selector: 'app-triage-dialog',
  imports: [ClrIcon, ClrModalModule],
  templateUrl: './triage-dialog.html',
  styleUrl: './triage-dialog.css',
})
export class TriageDialog {
  readonly request = model<TriageRequest | null>(null);
  readonly busy = input(false);
  readonly error = input<string | null>(null);
  readonly confirmed = output<TriageDecision>();

  protected readonly inputValue = inputValue;
  protected readonly minUntil = todayAsDateInput();
  protected readonly comment = linkedSignal({ source: this.request, computation: () => '' });
  protected readonly until = linkedSignal({ source: this.request, computation: () => '' });

  protected readonly open = computed(() => this.request() !== null);
  protected readonly actionText = computed(() =>
    this.request()?.status === 'ignored' ? 'Ignore' : 'Acknowledge',
  );
  protected readonly findingsText = computed(() => {
    const count = this.request()?.findings.length;
    if (count === 1) return 'finding';
    return `${count} findings`;
  });

  protected close(): void {
    this.request.set(null);
  }

  protected confirm(): void {
    const until = this.until();
    this.confirmed.emit({
      comment: this.comment().trim() || null,
      until: until ? endOfDayIso(until) : null,
    });
  }
}
