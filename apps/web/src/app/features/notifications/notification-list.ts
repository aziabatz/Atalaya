import { DatePipe } from '@angular/common';
import { httpResource } from '@angular/common/http';
import { Component, computed } from '@angular/core';
import { RouterLink } from '@angular/router';
import { ClrDatagridModule, ClrDatagridSortOrder } from '@clr/angular/data/datagrid';
import { ClrIcon } from '@clr/angular/icon';
import { Channel, NotificationSettings, channelReady } from '../../shared/notification-settings';
import { loadedItems } from '../../shared/resource';

interface Notification {
  id: string;
  time: string;
  channel: Channel;
  destination: string;
  subject: string;
  status: 'ok' | 'error';
  error: string | null;
  events: number;
  test: boolean;
}

@Component({
  selector: 'app-notification-list',
  imports: [ClrDatagridModule, ClrIcon, DatePipe, RouterLink],
  templateUrl: './notification-list.html',
  styleUrl: './notification-list.css',
})
export class NotificationList {
  protected readonly descending = ClrDatagridSortOrder.DESC;
  protected readonly notifications = httpResource<Notification[]>(() => '/api/notifications');
  protected readonly settings = httpResource<NotificationSettings>(
    () => '/api/settings/notifications',
  );
  protected readonly list = computed(() => loadedItems(this.notifications));
  protected readonly unconfigured = computed(() => {
    if (!this.settings.hasValue() || !this.notifications.hasValue()) return false;
    const settings = this.settings.value();
    const anyChannelReady = channelReady(settings, 'email') || channelReady(settings, 'webhook');
    return !anyChannelReady && this.list().length === 0;
  });

  protected channelIcon(channel: Channel): string {
    return channel === 'email' ? 'envelope' : 'nodes';
  }

  protected channelName(channel: Channel): string {
    return channel === 'email' ? 'Email' : 'Webhook';
  }
}
