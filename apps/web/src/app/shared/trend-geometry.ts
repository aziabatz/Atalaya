import { SEVERITIES, Severity, SeverityCount, TrendPoint } from './models';
import { DAY_MS } from './time-units';

export interface StackedPoint {
  point: TrendPoint;
  x: number;
  bottoms: Record<Severity, number>;
  tops: Record<Severity, number>;
  total: number;
}

export function dayNumber(date: string): number {
  return Date.parse(`${date}T00:00:00Z`) / DAY_MS;
}

export function formatDay(day: number, withYear = false): string {
  return new Date(day * DAY_MS).toLocaleDateString('en-GB', {
    day: 'numeric',
    month: 'short',
    year: withYear ? 'numeric' : undefined,
    timeZone: 'UTC',
  });
}

export function formatDate(date: string): string {
  return formatDay(dayNumber(date), true);
}

export function niceStep(max: number, count: number): number {
  const rawStep = Math.max(max, 1) / count;
  const magnitude = 10 ** Math.floor(Math.log10(rawStep));
  const multiplier = [1, 2, 5, 10].find((candidate) => candidate * magnitude >= rawStep) ?? 10;
  return Math.max(1, multiplier * magnitude);
}

export function stackSeverities(
  counts: SeverityCount,
): Pick<StackedPoint, 'bottoms' | 'tops' | 'total'> {
  const bottoms = {} as Record<Severity, number>;
  const tops = {} as Record<Severity, number>;
  let runningTotal = 0;
  for (const severity of SEVERITIES) {
    bottoms[severity] = runningTotal;
    runningTotal += counts[severity];
    tops[severity] = runningTotal;
  }
  return { bottoms, tops, total: runningTotal };
}

export function splitIntoConsecutiveDays(points: StackedPoint[]): StackedPoint[][] {
  const runs: StackedPoint[][] = [];
  let previousDay: number | null = null;
  for (const stacked of points) {
    const day = dayNumber(stacked.point.date);
    const startsNewRun = previousDay === null || day - previousDay > 1;
    if (startsNewRun) runs.push([]);
    runs[runs.length - 1].push(stacked);
    previousDay = day;
  }
  return runs;
}
