import { Injectable, computed, signal } from '@angular/core';
import { OS_LOGOS_AVAILABLE } from '../shared/os-logos.loader';

const STORAGE_KEY = 'atalaya.osIcons';

@Injectable({ providedIn: 'root' })
export class OsIconsSetting {
  readonly available = OS_LOGOS_AVAILABLE;
  private readonly chosen = signal(localStorage.getItem(STORAGE_KEY) !== 'false');
  readonly enabled = computed(() => this.available && this.chosen());

  set(enabled: boolean): void {
    this.chosen.set(enabled);
    localStorage.setItem(STORAGE_KEY, String(enabled));
  }
}
