import { Component, input, model, output } from '@angular/core';
import { ClrIcon } from '@clr/angular/icon';
import { inputChecked, inputValue } from '../../shared/dom-events';
import { EmailAuth, EmailSecurity, EmailSettings } from '../../shared/notification-settings';
import { SecretEdit, SecretField } from './secret-field';

const DEFAULT_PORTS: Record<EmailSecurity, number> = { starttls: 587, tls: 465, none: 25 };

const AUTH_OPTIONS: { value: EmailAuth; text: string }[] = [
  { value: 'password', text: 'SMTP with credentials' },
  { value: 'oauth2', text: 'OAuth2 (XOAUTH2)' },
  { value: 'relay', text: 'Relay without credentials' },
];

const INTERVAL_OPTIONS: { days: number; text: string }[] = [
  { days: 1, text: 'At most once a day' },
  { days: 3, text: 'At most every 3 days' },
  { days: 7, text: 'At most once a week' },
  { days: 14, text: 'At most every 2 weeks' },
  { days: 30, text: 'At most every 30 days' },
];

function isDefaultPort(port: number): boolean {
  return Object.values(DEFAULT_PORTS).includes(port);
}

@Component({
  selector: '[app-email-channel-settings]',
  imports: [ClrIcon, SecretField],
  templateUrl: './email-channel-settings.html',
  styleUrl: './email-channel-settings.css',
})
export class EmailChannelSettings {
  readonly email = input.required<EmailSettings>();
  readonly emailChange = output<EmailSettings>();
  readonly recipients = model.required<string>();
  readonly passwordEdit = model.required<SecretEdit>();
  readonly clientSecretEdit = model.required<SecretEdit>();

  protected readonly authOptions = AUTH_OPTIONS;
  protected readonly intervalOptions = INTERVAL_OPTIONS;
  protected readonly text = inputValue;
  protected readonly checked = inputChecked;

  protected set<K extends keyof EmailSettings>(key: K, value: EmailSettings[K]): void {
    this.emailChange.emit({ ...this.email(), [key]: value });
  }

  protected setPort(event: Event): void {
    this.set('port', Number(inputValue(event)));
  }

  protected setIntervalDays(event: Event): void {
    this.set('interval_days', Number(inputValue(event)));
  }

  protected setSecurity(event: Event): void {
    const security = inputValue(event) as EmailSecurity;
    const updated = { ...this.email(), security };
    if (isDefaultPort(updated.port)) updated.port = DEFAULT_PORTS[security];
    this.emailChange.emit(updated);
  }
}
