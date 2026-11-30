import { httpResource } from '@angular/common/http';
import { Component, computed, inject, signal } from '@angular/core';
import { RouterLink, RouterLinkActive, RouterOutlet } from '@angular/router';
import { ClrIcon } from '@clr/angular/icon';
import { ClrMainContainerModule } from '@clr/angular/layout/main-container';
import { ClrNavigationModule } from '@clr/angular/layout/nav';
import { ClrVerticalNavModule } from '@clr/angular/layout/vertical-nav';
import { GlobalSearch } from './core/global-search';
import { HealthStatus } from './core/health-status';
import { registerIcons } from './core/icons';
import { Login } from './core/login';
import { Session } from './core/session';
import { Theme } from './core/theme';
import { Target } from './shared/models';
import { loadedItems } from './shared/resource';

registerIcons();

const NAV_COLLAPSED_KEY = 'atalaya.navCollapsed';

@Component({
  selector: 'app-root',
  imports: [
    RouterOutlet,
    RouterLink,
    RouterLinkActive,
    ClrIcon,
    ClrMainContainerModule,
    ClrNavigationModule,
    ClrVerticalNavModule,
    GlobalSearch,
    HealthStatus,
    Login,
  ],
  templateUrl: './app.html',
  styleUrl: './app.css',
})
export class App {
  protected readonly session = inject(Session);
  protected readonly theme = inject(Theme);
  protected readonly navCollapsed = signal(localStorage.getItem(NAV_COLLAPSED_KEY) === 'true');
  private readonly targets = httpResource<Target[]>(() =>
    this.session.state() === 'logged-in' ? '/api/targets' : undefined,
  );
  protected readonly activeCriticalFindings = computed(() => {
    let critical = 0;
    for (const target of loadedItems(this.targets)) {
      if (target.findings) critical += target.findings.critical;
    }
    return critical;
  });
  protected readonly themeToggleLabel = computed(() =>
    this.theme.dark() ? 'Use light theme' : 'Use dark theme',
  );
  protected readonly themeToggleIcon = computed(() => (this.theme.dark() ? 'sun' : 'moon'));

  constructor() {
    void this.session.check();
  }

  protected setNavCollapsed(collapsed: boolean): void {
    this.navCollapsed.set(collapsed);
    localStorage.setItem(NAV_COLLAPSED_KEY, String(collapsed));
  }
}
