import { DatePipe } from '@angular/common';
import { HttpClient, httpResource } from '@angular/common/http';
import { Component, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { ClrIcon } from '@clr/angular/icon';
import { timer } from 'rxjs';
import { inputChecked, inputValue } from '../../shared/dom-events';
import { intervalText } from '../../shared/format';
import { HOURS_PER_WEEK } from '../../shared/time-units';

interface Schedule {
  scans_enabled: boolean;
  scan_interval_hours: number;
  worker_heartbeat: string | null;
  worker_running: boolean;
}

type ScheduleUpdate = Partial<Pick<Schedule, 'scans_enabled' | 'scan_interval_hours'>>;

const SCAN_INTERVALS_IN_HOURS = [1, 6, 12, 24, 48, HOURS_PER_WEEK];
const REFRESH_INTERVAL_MS = 60_000;

@Component({
  selector: 'app-schedule-card',
  imports: [ClrIcon, DatePipe],
  templateUrl: './schedule-card.html',
  styleUrl: './schedule-card.css',
})
export class ScheduleCard {
  private readonly http = inject(HttpClient);

  protected readonly intervals = SCAN_INTERVALS_IN_HOURS;
  protected readonly schedule = httpResource<Schedule>(() => '/api/settings/schedule');
  protected readonly saving = signal(false);
  protected readonly saveError = signal<string | null>(null);

  constructor() {
    timer(REFRESH_INTERVAL_MS, REFRESH_INTERVAL_MS)
      .pipe(takeUntilDestroyed())
      .subscribe(() => this.schedule.reload());
  }

  protected readonly intervalText = intervalText;

  protected setScansEnabled(event: Event): void {
    this.save({ scans_enabled: inputChecked(event) });
  }

  protected setScanInterval(event: Event): void {
    this.save({ scan_interval_hours: Number(inputValue(event)) });
  }

  protected save(update: ScheduleUpdate): void {
    this.saving.set(true);
    this.saveError.set(null);
    this.http.put<Schedule>('/api/settings/schedule', update).subscribe({
      next: (saved) => {
        this.schedule.set(saved);
        this.saving.set(false);
      },
      error: () => {
        this.saveError.set('Could not save the schedule.');
        this.saving.set(false);
        this.schedule.reload();
      },
    });
  }
}
