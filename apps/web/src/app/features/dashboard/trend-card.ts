import { httpResource } from '@angular/common/http';
import { Component, computed, signal } from '@angular/core';
import { TrendPoint } from '../../shared/models';
import { loadedItems } from '../../shared/resource';
import { TrendChart } from '../../shared/trend-chart';

const TREND_RANGES_IN_DAYS = [30, 90, 365];

@Component({
  selector: '[app-trend-card]',
  imports: [TrendChart],
  templateUrl: './trend-card.html',
  styleUrl: './trend-card.css',
})
export class TrendCard {
  protected readonly ranges = TREND_RANGES_IN_DAYS;
  protected readonly days = signal(TREND_RANGES_IN_DAYS[0]);
  protected readonly trend = httpResource<TrendPoint[]>(() => `/api/trends?days=${this.days()}`);
  protected readonly points = computed(() => loadedItems(this.trend));
  protected readonly enoughPoints = computed(() => this.points().length >= 2);
}
