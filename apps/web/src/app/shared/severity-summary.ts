import { Component, computed, input } from '@angular/core';
import { SEVERITIES, SEVERITY_LABELS, SeverityCount } from './models';
import { NOT_MATCHED_YET_TEXT } from './target-matching';

@Component({
  selector: 'app-severity-summary',
  templateUrl: './severity-summary.html',
  styleUrl: './severity-summary.css',
})
export class SeveritySummary {
  protected readonly severities = SEVERITIES;
  protected readonly notMatchedYetText = NOT_MATCHED_YET_TEXT;
  protected readonly labels = SEVERITY_LABELS;
  readonly counts = input.required<SeverityCount | null>();

  protected readonly total = computed(() => {
    const counts = this.counts();
    if (!counts) return 0;
    return counts.critical + counts.high + counts.medium + counts.low;
  });

  protected initial(label: string): string {
    return label[0];
  }
}
