import { Scan } from './models';
import { HOURS_PER_WEEK } from './time-units';

export function osvUrl(id: string): string {
  return `https://osv.dev/vulnerability/${encodeURIComponent(id)}`;
}

export function scanDuration(scan: Scan): string {
  const milliseconds = Date.parse(scan.finished) - Date.parse(scan.started);
  if (milliseconds < 1000) return `${milliseconds} ms`;
  const seconds = Math.round(milliseconds / 1000);
  if (seconds < 60) return `${seconds} s`;
  const minutes = Math.floor(seconds / 60);
  return `${minutes} min ${seconds % 60} s`;
}

export function intervalText(hours: number): string {
  if (hours === 1) return '1 hour';
  if (hours === HOURS_PER_WEEK) return '1 week';
  return `${hours} hours`;
}

export function plural(count: number, word: string): string {
  const suffix = count === 1 ? '' : 's';
  return `${count} ${word}${suffix}`;
}
