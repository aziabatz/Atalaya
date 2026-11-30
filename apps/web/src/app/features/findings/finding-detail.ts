import { formatDate, formatPercent } from '@angular/common';
import { Component, computed, inject, input, LOCALE_ID } from '@angular/core';
import { FINDING_STATUS_TEXT } from '../../shared/finding-status';
import { osvUrl } from '../../shared/format';
import { Finding, FindingHistoryEntry } from '../../shared/models';

const DAY_FORMAT = 'dd/MM/yyyy';
const TIME_FORMAT = 'dd/MM/yyyy HH:mm';

@Component({
  selector: '[app-finding-detail]',
  templateUrl: './finding-detail.html',
  styleUrl: './finding-detail.css',
})
export class FindingDetail {
  private readonly locale = inject(LOCALE_ID);

  readonly finding = input.required<Finding>();

  protected readonly osvUrl = osvUrl;
  protected readonly statusText = FINDING_STATUS_TEXT;

  protected readonly detectionText = computed(() => {
    const finding = this.finding();
    let text = `Detected on ${this.formatTime(finding.detected)}`;
    if (finding.fixed_at) text += `, fixed on ${this.formatTime(finding.fixed_at)}`;
    return text + '.';
  });

  protected readonly hasTriageNote = computed(() => {
    const finding = this.finding();
    return Boolean(finding.comment || finding.until);
  });

  protected readonly triageText = computed(() => {
    const finding = this.finding();
    let text = FINDING_STATUS_TEXT[finding.status];
    if (finding.until) text += ` until ${this.formatDay(finding.until)}`;
    if (finding.comment) text += `: ${finding.comment}`;
    return text;
  });

  protected readonly kevText = computed(() => {
    const kev = this.finding().kev;
    if (!kev) return null;
    let text = `Known exploited (CISA KEV) since ${kev.date_added}`;
    if (kev.due_date) text += `, remediation due ${kev.due_date}`;
    if (kev.ransomware) text += ', used in ransomware campaigns';
    return text + '.';
  });

  protected readonly epssText = computed(() => {
    const epss = this.finding().epss;
    if (!epss) return null;
    const score = formatPercent(epss.score, this.locale, '1.0-2');
    const percentile = formatPercent(epss.percentile, this.locale, '1.0-1');
    return `EPSS ${score} (percentile ${percentile}).`;
  });

  protected historyTransition(entry: FindingHistoryEntry): string {
    if (!entry.from_status) return 'Detected';
    return `${FINDING_STATUS_TEXT[entry.from_status]} → ${FINDING_STATUS_TEXT[entry.to_status]}`;
  }

  protected formatDay(value: string): string {
    return formatDate(value, DAY_FORMAT, this.locale);
  }

  protected formatTime(value: string): string {
    return formatDate(value, TIME_FORMAT, this.locale);
  }
}
