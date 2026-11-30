import { Severity } from './models';

export type Channel = 'email' | 'webhook';
export type EmailAuth = 'password' | 'oauth2' | 'relay';
export type EmailSecurity = 'starttls' | 'tls' | 'none';

export interface EmailSettings {
  enabled: boolean;
  auth: EmailAuth;
  host: string;
  port: number;
  security: EmailSecurity;
  username: string;
  oauth_token_url: string;
  oauth_client_id: string;
  oauth_scope: string;
  from_address: string;
  recipients: string[];
  subject_prefix: string;
  interval_days: number;
  has_password: boolean;
  has_oauth_client_secret: boolean;
}

export interface WebhookSettings {
  enabled: boolean;
  url: string;
  timeout_seconds: number;
  has_secret: boolean;
}

export interface NotificationRules {
  min_severity: Severity;
  kev_only: boolean;
  first_match: boolean;
  scan_failures: boolean;
  sync_failures: boolean;
}

export interface NotificationSettings {
  email: EmailSettings;
  webhook: WebhookSettings;
  rules: NotificationRules;
}

function emailReady(email: EmailSettings): boolean {
  const hasHost = Boolean(email.host);
  const hasSender = Boolean(email.from_address);
  const hasRecipients = email.recipients.length > 0;
  return email.enabled && hasHost && hasSender && hasRecipients;
}

function webhookReady(webhook: WebhookSettings): boolean {
  return webhook.enabled && Boolean(webhook.url);
}

export function channelReady(settings: NotificationSettings, channel: Channel): boolean {
  if (channel === 'webhook') return webhookReady(settings.webhook);
  return emailReady(settings.email);
}
