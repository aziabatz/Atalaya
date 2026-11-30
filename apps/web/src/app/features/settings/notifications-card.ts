import { HttpClient, httpResource } from '@angular/common/http';
import { Component, computed, inject, linkedSignal, signal } from '@angular/core';
import { RouterLink } from '@angular/router';
import { ClrIcon } from '@clr/angular/icon';
import { firstValueFrom } from 'rxjs';
import { errorText } from '../../shared/http-error';
import { Channel, NotificationSettings } from '../../shared/notification-settings';
import { ChannelTest, ChannelTestResult } from './channel-test';
import { EmailChannelSettings } from './email-channel-settings';
import { NotificationRulesSettings } from './notification-rules-settings';
import { KEEP_STORED_SECRET, SecretEdit } from './secret-field';
import { WebhookChannelSettings } from './webhook-channel-settings';

type SecretFieldName = 'password' | 'oauth_client_secret' | 'secret';

const OMITTED_FIELD_KEEPS_STORED_SECRET = {};
const EMPTY_VALUE_CLEARS_STORED_SECRET = '';

interface TestResponse {
  ok: boolean;
  error: string | null;
}

function parseRecipients(text: string): string[] {
  return text.split(/[\s,;]+/).filter((address) => address !== '');
}

function secretRequestField(
  fieldName: SecretFieldName,
  edit: SecretEdit,
): Partial<Record<SecretFieldName, string>> {
  switch (edit.action) {
    case 'keep-stored':
      return OMITTED_FIELD_KEEPS_STORED_SECRET;
    case 'clear-stored':
      return { [fieldName]: EMPTY_VALUE_CLEARS_STORED_SECRET };
    case 'set-new':
      return { [fieldName]: edit.newSecret };
  }
}

@Component({
  selector: 'app-notifications-card',
  imports: [
    ChannelTest,
    ClrIcon,
    EmailChannelSettings,
    NotificationRulesSettings,
    RouterLink,
    WebhookChannelSettings,
  ],
  templateUrl: './notifications-card.html',
  styleUrl: './notifications-card.css',
})
export class NotificationsCard {
  private readonly http = inject(HttpClient);

  protected readonly settings = httpResource<NotificationSettings>(() => '/api/settings/notifications');
  protected readonly draft = linkedSignal<NotificationSettings | null>(() =>
    this.settings.hasValue() ? this.settings.value() : null,
  );
  protected readonly recipients = linkedSignal(() =>
    this.settings.hasValue() ? this.settings.value().email.recipients.join('\n') : '',
  );
  protected readonly passwordEdit = signal<SecretEdit>(KEEP_STORED_SECRET);
  protected readonly clientSecretEdit = signal<SecretEdit>(KEEP_STORED_SECRET);
  protected readonly webhookSecretEdit = signal<SecretEdit>(KEEP_STORED_SECRET);

  protected readonly saving = signal(false);
  protected readonly saved = signal(false);
  protected readonly saveError = signal<string | null>(null);
  protected readonly testing = signal<Channel | null>(null);
  protected readonly testResult = signal<ChannelTestResult | null>(null);
  protected readonly busy = computed(() => this.saving() || this.testing() !== null);

  protected updateDraft<K extends keyof NotificationSettings>(
    section: K,
    value: NotificationSettings[K],
  ): void {
    this.saved.set(false);
    this.draft.update((draft) => (draft ? { ...draft, [section]: value } : draft));
  }

  private requestBody(draft: NotificationSettings): object {
    const { has_password, has_oauth_client_secret, ...email } = draft.email;
    const { has_secret, ...webhook } = draft.webhook;
    const emailBody = {
      ...email,
      recipients: parseRecipients(this.recipients()),
      ...secretRequestField('password', this.passwordEdit()),
      ...secretRequestField('oauth_client_secret', this.clientSecretEdit()),
    };
    const webhookBody = {
      ...webhook,
      ...secretRequestField('secret', this.webhookSecretEdit()),
    };
    return { email: emailBody, webhook: webhookBody, rules: draft.rules };
  }

  protected async save(): Promise<boolean> {
    const draft = this.draft();
    if (!draft) return false;
    this.saving.set(true);
    this.saved.set(false);
    this.saveError.set(null);
    try {
      const result = await firstValueFrom(
        this.http.put<NotificationSettings>('/api/settings/notifications', this.requestBody(draft)),
      );
      this.settings.set(result);
      this.passwordEdit.set(KEEP_STORED_SECRET);
      this.clientSecretEdit.set(KEEP_STORED_SECRET);
      this.webhookSecretEdit.set(KEEP_STORED_SECRET);
      this.saved.set(true);
      return true;
    } catch (error) {
      this.saveError.set(errorText(error, 'Could not save the notification settings.'));
      return false;
    } finally {
      this.saving.set(false);
    }
  }

  protected async saveAndTest(channel: Channel): Promise<void> {
    this.testResult.set(null);
    const settingsSaved = await this.save();
    if (settingsSaved) await this.testSavedSettings(channel);
  }

  private async testSavedSettings(channel: Channel): Promise<void> {
    this.testing.set(channel);
    try {
      const response = await firstValueFrom(
        this.http.post<TestResponse>('/api/notifications/test', { channel }),
      );
      this.testResult.set({ ...response, channel });
    } catch {
      this.testResult.set({ ok: false, error: 'The test request failed.', channel });
    } finally {
      this.testing.set(null);
    }
  }
}
