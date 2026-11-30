import { HttpClient, HttpErrorResponse, HttpInterceptorFn } from '@angular/common/http';
import { inject, Injectable, signal } from '@angular/core';
import { firstValueFrom, tap } from 'rxjs';

type SessionState = 'checking' | 'logged-in' | 'logged-out';

const UNAUTHORIZED = 401;

function isUnauthorized(error: unknown): boolean {
  return error instanceof HttpErrorResponse && error.status === UNAUTHORIZED;
}

@Injectable({ providedIn: 'root' })
export class Session {
  private readonly http = inject(HttpClient);
  private readonly currentState = signal<SessionState>('checking');
  private readonly lastLogoutFailed = signal(false);
  readonly state = this.currentState.asReadonly();
  readonly logoutFailed = this.lastLogoutFailed.asReadonly();

  async check(): Promise<void> {
    try {
      await firstValueFrom(this.http.get('/api/session'));
      this.currentState.set('logged-in');
    } catch (error) {
      const loginNeeded = isUnauthorized(error);
      this.currentState.set(loginNeeded ? 'logged-out' : 'logged-in');
    }
  }

  async logIn(password: string): Promise<void> {
    await firstValueFrom(this.http.post('/api/login', { password }));
    this.lastLogoutFailed.set(false);
    this.currentState.set('logged-in');
  }

  async logOut(): Promise<void> {
    this.lastLogoutFailed.set(false);
    try {
      await firstValueFrom(this.http.post('/api/logout', null));
      this.currentState.set('logged-out');
    } catch {
      this.lastLogoutFailed.set(true);
    }
  }

  markLoggedOut(): void {
    this.currentState.set('logged-out');
  }
}

export const showLoginWhenUnauthorized: HttpInterceptorFn = (request, next) => {
  const session = inject(Session);
  return next(request).pipe(
    tap({
      error: (error: unknown) => {
        if (isUnauthorized(error)) session.markLoggedOut();
      },
    }),
  );
};
