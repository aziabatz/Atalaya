import { httpResource } from '@angular/common/http';
import { Component, computed, inject, signal } from '@angular/core';
import { ClrIcon } from '@clr/angular/icon';
import { OsIconsSetting } from '../../core/os-icons-setting';
import { inputChecked } from '../../shared/dom-events';
import { NotificationsCard } from './notifications-card';
import { ScheduleCard } from './schedule-card';

@Component({
  selector: 'app-settings',
  imports: [ClrIcon, NotificationsCard, ScheduleCard],
  templateUrl: './settings.html',
  styleUrl: './settings.css',
})
export class Settings {
  protected readonly osIcons = inject(OsIconsSetting);
  protected readonly key = httpResource<{ public_key: string; fingerprint: string }>(
    () => '/api/ssh/public-key',
  );
  protected readonly copied = signal(false);
  protected readonly copyText = computed(() => (this.copied() ? 'Copied' : 'Copy'));
  protected readonly copyIcon = computed(() => (this.copied() ? 'check' : 'copy'));

  protected setOsIcons(event: Event): void {
    this.osIcons.set(inputChecked(event));
  }

  protected async copy(text: string): Promise<void> {
    await navigator.clipboard.writeText(text);
    this.copied.set(true);
  }
}
