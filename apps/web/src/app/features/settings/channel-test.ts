import { Component, computed, input, output } from '@angular/core';
import { ClrIcon } from '@clr/angular/icon';
import { Channel } from '../../shared/notification-settings';

export interface ChannelTestResult {
  channel: Channel;
  ok: boolean;
  error: string | null;
}

@Component({
  selector: '[app-channel-test]',
  imports: [ClrIcon],
  templateUrl: './channel-test.html',
  styleUrl: './channel-test.css',
})
export class ChannelTest {
  readonly channel = input.required<Channel>();
  readonly busy = input(false);
  readonly testing = input<Channel | null>(null);
  readonly result = input<ChannelTestResult | null>(null);
  readonly saveAndTest = output<void>();

  protected readonly icon = computed(() => (this.channel() === 'email' ? 'envelope' : 'nodes'));
  protected readonly running = computed(() => this.testing() === this.channel());
  protected readonly ownResult = computed(() => {
    const result = this.result();
    if (result && result.channel === this.channel()) return result;
    return null;
  });
}
