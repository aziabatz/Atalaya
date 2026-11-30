import { Component, computed, input, model, signal } from '@angular/core';
import { ClrIcon } from '@clr/angular/icon';
import { inputValue } from '../../shared/dom-events';
import { fingerprintsIn } from '../../shared/host-connection';

@Component({
  selector: 'app-atalaya-user-access',
  imports: [ClrIcon],
  templateUrl: './atalaya-user-access.html',
  styleUrl: './atalaya-user-access.css',
})
export class AtalayaUserAccess {
  readonly command = input.required<string>();
  readonly matchingFingerprint = input.required<string | null>();
  readonly commandOutput = model.required<string>();

  protected readonly copied = signal(false);
  protected readonly copyText = computed(() => (this.copied() ? 'Copied' : 'Copy'));
  protected readonly copyIcon = computed(() => (this.copied() ? 'check' : 'copy'));
  protected readonly outputHasFingerprint = computed(
    () => fingerprintsIn(this.commandOutput()).length > 0,
  );
  protected readonly text = inputValue;

  protected async copy(): Promise<void> {
    await navigator.clipboard.writeText(this.command());
    this.copied.set(true);
  }
}
