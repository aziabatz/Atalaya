import { Component, computed, input, model } from '@angular/core';
import { inputValue } from '../../shared/dom-events';
import { HostKey } from '../../shared/host-connection';
import { HostKeyChoice } from './host-key-choice';

export type LoginMethod = 'password' | 'private-key' | 'already-authorized';

const LOGIN_METHODS: { value: LoginMethod; text: string }[] = [
  { value: 'password', text: 'Password' },
  { value: 'private-key', text: 'Private key' },
  { value: 'already-authorized', text: "Atalaya's key is already authorized" },
];

@Component({
  selector: 'app-existing-account-access',
  imports: [HostKeyChoice],
  templateUrl: './existing-account-access.html',
  styleUrl: './existing-account-access.css',
})
export class ExistingAccountAccess {
  readonly keys = input.required<HostKey[]>();
  readonly fingerprint = model.required<string | null>();
  readonly fingerprintConfirmed = model.required<boolean>();
  readonly user = model.required<string>();
  readonly loginMethod = model.required<LoginMethod>();
  readonly secret = model.required<string>();

  protected readonly loginMethods = LOGIN_METHODS;
  protected readonly usesSecret = computed(() => this.loginMethod() !== 'already-authorized');
  protected readonly text = inputValue;

  protected changeConfirmation(confirmed: boolean): void {
    this.secret.set('');
    this.fingerprintConfirmed.set(confirmed);
  }

  protected chooseLoginMethod(method: LoginMethod): void {
    this.secret.set('');
    this.loginMethod.set(method);
  }
}
