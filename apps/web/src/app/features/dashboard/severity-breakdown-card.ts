import { Component, computed, input } from '@angular/core';
import { SEVERITIES, SEVERITY_LABELS, SeverityCount } from '../../shared/models';

@Component({
  selector: '[app-severity-breakdown-card]',
  templateUrl: './severity-breakdown-card.html',
  styleUrl: './severity-breakdown-card.css',
})
export class SeverityBreakdownCard {
  readonly counts = input.required<SeverityCount>();
  readonly total = input.required<number>();

  protected readonly severities = SEVERITIES;
  protected readonly labels = SEVERITY_LABELS;

  protected readonly barLabel = computed(() =>
    SEVERITIES.map((severity) => `${SEVERITY_LABELS[severity]}: ${this.counts()[severity]}`).join(
      ', ',
    ),
  );
}
