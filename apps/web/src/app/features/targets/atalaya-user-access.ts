import { Clipboard } from '@angular/cdk/clipboard';
import { Component, computed, inject, input, model, signal } from '@angular/core';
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
  private readonly clipboard = inject(Clipboard);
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

  protected copy(): void {
    this.copied.set(this.clipboard.copy(this.command()));
  }
}
