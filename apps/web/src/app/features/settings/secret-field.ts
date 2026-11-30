import { Component, computed, input, model } from '@angular/core';
import { inputValue } from '../../shared/dom-events';

export type SecretEdit =
  | { action: 'keep-stored' }
  | { action: 'clear-stored' }
  | { action: 'set-new'; newSecret: string };

export const KEEP_STORED_SECRET: SecretEdit = { action: 'keep-stored' };

@Component({
  selector: 'app-secret-field',
  templateUrl: './secret-field.html',
  styleUrl: './secret-field.css',
})
export class SecretField {
  readonly fieldId = input.required<string>();
  readonly stored = input.required<boolean>();
  readonly edit = model.required<SecretEdit>();

  protected readonly typedSecret = computed(() => {
    const edit = this.edit();
    return edit.action === 'set-new' ? edit.newSecret : '';
  });
  protected readonly willBeCleared = computed(() => this.edit().action === 'clear-stored');
  private readonly keepsStoredValue = computed(() => this.stored() && !this.willBeCleared());

  protected readonly placeholder = computed(() =>
    this.keepsStoredValue() ? 'Saved; type to replace' : '',
  );
  protected readonly canClear = computed(() => this.keepsStoredValue() && !this.typedSecret());

  protected type(event: Event): void {
    const newSecret = inputValue(event);
    if (newSecret) this.edit.set({ action: 'set-new', newSecret });
    else this.edit.set(KEEP_STORED_SECRET);
  }

  protected clear(): void {
    this.edit.set({ action: 'clear-stored' });
  }
}
