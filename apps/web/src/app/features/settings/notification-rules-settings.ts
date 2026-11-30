import { Component, input, output } from '@angular/core';
import { inputChecked, inputValue } from '../../shared/dom-events';
import { Severity } from '../../shared/models';
import { NotificationRules } from '../../shared/notification-settings';

const SEVERITY_OPTIONS: { value: Severity; text: string }[] = [
  { value: 'critical', text: 'Critical' },
  { value: 'high', text: 'High and above' },
  { value: 'medium', text: 'Medium and above' },
  { value: 'low', text: 'All severities' },
];

@Component({
  selector: '[app-notification-rules-settings]',
  templateUrl: './notification-rules-settings.html',
  styleUrl: './notification-rules-settings.css',
})
export class NotificationRulesSettings {
  readonly rules = input.required<NotificationRules>();
  readonly rulesChange = output<NotificationRules>();

  protected readonly severityOptions = SEVERITY_OPTIONS;
  protected readonly checked = inputChecked;

  protected setMinSeverity(event: Event): void {
    this.set('min_severity', inputValue(event) as Severity);
  }

  protected set<K extends keyof NotificationRules>(key: K, value: NotificationRules[K]): void {
    this.rulesChange.emit({ ...this.rules(), [key]: value });
  }
}
