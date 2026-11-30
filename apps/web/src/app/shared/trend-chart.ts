import { Component, computed, DestroyRef, ElementRef, inject, input, signal } from '@angular/core';
import { SEVERITIES, SEVERITY_LABELS, Severity, TrendPoint } from './models';
import {
  dayNumber,
  formatDate,
  formatDay,
  niceStep,
  splitIntoConsecutiveDays,
  stackSeverities,
  StackedPoint,
} from './trend-geometry';
import { TrendTooltip } from './trend-tooltip';

const CHART_HEIGHT = 220;
const MARGIN = { top: 10, right: 12, bottom: 24, left: 40 };
const MIN_TICK_SPACING = 80;
const Y_TICK_COUNT = 4;
const SINGLE_DAY_HALF_WIDTH = 2;
const DAYS_BEFORE_SHOWING_YEAR = 180;

interface DayRange {
  first: number;
  last: number;
  span: number;
}

interface YScale {
  max: number;
  step: number;
}

interface AreaPath {
  severity: Severity;
  path: string;
}

interface XTick {
  x: number;
  label: string;
  anchor: 'start' | 'middle' | 'end';
}

@Component({
  selector: 'app-trend-chart',
  imports: [TrendTooltip],
  templateUrl: './trend-chart.html',
  styleUrl: './trend-chart.css',
})
export class TrendChart {
  readonly points = input.required<TrendPoint[]>();

  protected readonly height = CHART_HEIGHT;
  protected readonly margin = MARGIN;
  protected readonly labels = SEVERITY_LABELS;
  protected readonly severities = SEVERITIES;
  protected readonly width = signal(0);
  protected readonly hoveredIndex = signal<number | null>(null);

  protected readonly plotRight = computed(() => this.width() - MARGIN.right);
  protected readonly plotBottom = computed(() => CHART_HEIGHT - MARGIN.bottom);

  private readonly host = inject<ElementRef<HTMLElement>>(ElementRef).nativeElement;

  constructor() {
    const observer = new ResizeObserver(([entry]) => this.width.set(entry.contentRect.width));
    observer.observe(this.host);
    inject(DestroyRef).onDestroy(() => observer.disconnect());
  }

  private readonly dayRange = computed<DayRange>(() => {
    const points = this.points();
    if (!points.length) return { first: 0, last: 0, span: 1 };
    const first = dayNumber(points[0].date);
    const last = dayNumber(points[points.length - 1].date);
    return { first, last, span: Math.max(1, last - first) };
  });

  private xForDay(day: number): number {
    const { first, span } = this.dayRange();
    const plotWidth = this.plotRight() - MARGIN.left;
    return MARGIN.left + ((day - first) / span) * plotWidth;
  }

  private readonly stackedPoints = computed<StackedPoint[]>(() =>
    this.points().map((point) => ({
      point,
      x: this.xForDay(dayNumber(point.date)),
      ...stackSeverities(point.findings),
    })),
  );

  private readonly yScale = computed<YScale>(() => {
    const highestValues = this.stackedPoints().map((stacked) =>
      Math.max(stacked.total, stacked.point.kev),
    );
    const highest = Math.max(0, ...highestValues);
    const step = niceStep(highest, Y_TICK_COUNT);
    const roundedUp = Math.ceil(highest / step) * step;
    return { max: Math.max(step, roundedUp), step };
  });

  private yForValue(value: number): number {
    const plotHeight = this.plotBottom() - MARGIN.top;
    return this.plotBottom() - (value / this.yScale().max) * plotHeight;
  }

  private readonly runs = computed(() => splitIntoConsecutiveDays(this.stackedPoints()));

  protected readonly areas = computed(() => {
    const areas: AreaPath[] = [];
    for (const run of this.runs()) {
      for (const severity of SEVERITIES) {
        areas.push({ severity, path: this.areaPath(run, severity) });
      }
    }
    return areas;
  });

  protected readonly kevLines = computed(() =>
    this.runs()
      .filter((run) => run.length > 1)
      .map((run) => this.kevLinePath(run)),
  );

  protected readonly yTicks = computed(() => {
    const { max, step } = this.yScale();
    const ticks = [];
    for (let value = 0; value <= max; value += step) {
      ticks.push({ value, y: this.yForValue(value) });
    }
    return ticks;
  });

  protected readonly xTicks = computed(() => {
    const { first, last, span } = this.dayRange();
    const plotWidth = this.plotRight() - MARGIN.left;
    const tickCount = Math.max(2, Math.floor(plotWidth / MIN_TICK_SPACING));
    const daysPerTick = Math.max(1, Math.ceil(span / (tickCount - 1)));
    const withYear = span > DAYS_BEFORE_SHOWING_YEAR;
    const ticks: XTick[] = [];
    for (let day = first; day <= last; day += daysPerTick) {
      const x = this.xForDay(day);
      ticks.push({ x, label: formatDay(day, withYear), anchor: this.tickAnchor(x) });
    }
    return ticks;
  });

  protected readonly hoveredPoint = computed(() => {
    const index = this.hoveredIndex();
    if (index === null) return null;
    return this.stackedPoints()[index] ?? null;
  });

  protected readonly tooltipOnLeft = computed(() => {
    const hovered = this.hoveredPoint();
    return hovered !== null && hovered.x > this.width() / 2;
  });

  protected readonly summary = computed(() => {
    const latest = this.stackedPoints().at(-1);
    if (!latest) return 'Trend of active findings';
    const firstDate = formatDate(this.points()[0].date);
    const latestDate = formatDate(latest.point.date);
    const bySeverity = SEVERITIES.map(
      (severity) => `${latest.point.findings[severity]} ${severity}`,
    ).join(', ');
    return (
      `Active findings from ${firstDate} to ${latestDate}; ` +
      `latest: ${latest.total} (${bySeverity}), ` +
      `${latest.point.kev} known exploited`
    );
  });

  protected onPointerMove(event: PointerEvent): void {
    const svg = event.currentTarget as SVGSVGElement;
    const pointerX = event.clientX - svg.getBoundingClientRect().left;
    let nearestIndex: number | null = null;
    let nearestDistance = Infinity;
    this.stackedPoints().forEach((stacked, index) => {
      const distance = Math.abs(stacked.x - pointerX);
      if (distance < nearestDistance) {
        nearestIndex = index;
        nearestDistance = distance;
      }
    });
    this.hoveredIndex.set(nearestIndex);
  }

  private tickAnchor(x: number): XTick['anchor'] {
    if (x < MARGIN.left + MIN_TICK_SPACING / 2) return 'start';
    if (x > this.plotRight() - MIN_TICK_SPACING / 2) return 'end';
    return 'middle';
  }

  private areaXs(run: StackedPoint[], stacked: StackedPoint): number[] {
    if (run.length > 1) return [stacked.x];
    return [stacked.x - SINGLE_DAY_HALF_WIDTH, stacked.x + SINGLE_DAY_HALF_WIDTH];
  }

  private areaPath(run: StackedPoint[], severity: Severity): string {
    const upperEdge: string[] = [];
    const lowerEdge: string[] = [];
    for (const stacked of run) {
      for (const x of this.areaXs(run, stacked)) {
        upperEdge.push(`${x},${this.yForValue(stacked.tops[severity])}`);
        lowerEdge.push(`${x},${this.yForValue(stacked.bottoms[severity])}`);
      }
    }
    lowerEdge.reverse();
    return `M${upperEdge.join('L')}L${lowerEdge.join('L')}Z`;
  }

  private kevLinePath(run: StackedPoint[]): string {
    const corners = run.map((stacked) => `${stacked.x},${this.yForValue(stacked.point.kev)}`);
    return 'M' + corners.join('L');
  }
}
