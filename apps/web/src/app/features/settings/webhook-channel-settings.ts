import { Component, input, model, output } from '@angular/core';
import { inputChecked, inputValue } from '../../shared/dom-events';
import { WebhookSettings } from '../../shared/notification-settings';
import { SecretEdit, SecretField } from './secret-field';

@Component({
  selector: '[app-webhook-channel-settings]',
  imports: [SecretField],
  templateUrl: './webhook-channel-settings.html',
  styleUrl: './webhook-channel-settings.css',
})
export class WebhookChannelSettings {
  readonly webhook = input.required<WebhookSettings>();
  readonly webhookChange = output<WebhookSettings>();
  readonly secretEdit = model.required<SecretEdit>();

  protected readonly text = inputValue;
  protected readonly checked = inputChecked;

  protected set<K extends keyof WebhookSettings>(key: K, value: WebhookSettings[K]): void {
    this.webhookChange.emit({ ...this.webhook(), [key]: value });
  }

  protected setTimeoutSeconds(event: Event): void {
    this.set('timeout_seconds', Number(inputValue(event)));
  }
}
