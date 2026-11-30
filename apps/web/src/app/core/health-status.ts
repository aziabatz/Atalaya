import { HttpClient, HttpErrorResponse } from '@angular/common/http';
import { Component, computed, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { ClrTooltipModule } from '@clr/angular/popover/tooltip';
import { catchError, map, of, switchMap, timer } from 'rxjs';

const POLL_INTERVAL_MS = 60_000;

type HealthState = 'loading' | 'ok' | 'db' | 'down';

const STATE_TEXT: Record<HealthState, string> = {
  loading: 'Checking the service…',
  ok: 'API and database up',
  db: 'Database unreachable',
  down: 'API unreachable',
};

function stateFromError(error: HttpErrorResponse): HealthState {
  const databaseDown = error.status === 503 && error.error?.db === false;
  return databaseDown ? 'db' : 'down';
}

@Component({
  selector: 'app-health-status',
  imports: [ClrTooltipModule],
  templateUrl: './health-status.html',
  styleUrl: './health-status.css',
})
export class HealthStatus {
  private readonly http = inject(HttpClient);

  protected readonly state = signal<HealthState>('loading');
  protected readonly checked = signal<string | null>(null);
  protected readonly text = computed(() => STATE_TEXT[this.state()]);

  constructor() {
    timer(0, POLL_INTERVAL_MS)
      .pipe(
        switchMap(() =>
          this.http.get('/api/health').pipe(
            map((): HealthState => 'ok'),
            catchError((error: HttpErrorResponse) => of(stateFromError(error))),
          ),
        ),
        takeUntilDestroyed(),
      )
      .subscribe((state) => {
        this.state.set(state);
        this.checked.set(new Date().toLocaleTimeString());
      });
  }
}
