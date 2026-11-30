import { Component, computed, input } from '@angular/core';
import { SEVERITY_LABELS, Severity } from './models';

@Component({
  selector: 'app-severity-label',
  templateUrl: './severity-label.html',
})
export class SeverityLabel {
  readonly severity = input.required<Severity>();
  protected readonly text = computed(() => SEVERITY_LABELS[this.severity()]);
}
