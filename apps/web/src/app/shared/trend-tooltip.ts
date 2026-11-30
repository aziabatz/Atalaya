import { Component, computed, input } from '@angular/core';
import { SEVERITIES, SEVERITY_LABELS } from './models';
import { formatDate, StackedPoint } from './trend-geometry';

@Component({
  selector: '[app-trend-tooltip]',
  templateUrl: './trend-tooltip.html',
  styleUrl: './trend-tooltip.css',
})
export class TrendTooltip {
  readonly stacked = input.required<StackedPoint>();

  protected readonly labels = SEVERITY_LABELS;
  protected readonly severities = SEVERITIES;
  protected readonly date = computed(() => formatDate(this.stacked().point.date));
}
