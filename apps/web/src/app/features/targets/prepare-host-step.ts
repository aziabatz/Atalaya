import { Component, computed, input, model } from '@angular/core';
import { ClrIcon } from '@clr/angular/icon';

export interface SetupCommand {
  user: string;
  needs_sudo: boolean;
  command: string;
}

@Component({
  selector: 'app-prepare-host-step',
  imports: [ClrIcon],
  templateUrl: './prepare-host-step.html',
  styleUrl: './prepare-host-step.css',
})
export class PrepareHostStep {
  readonly setup = input.required<SetupCommand | null>();
  readonly address = input.required<string>();
  readonly copied = model(false);

  protected readonly copyText = computed(() => (this.copied() ? 'Copied' : 'Copy'));
  protected readonly copyIcon = computed(() => (this.copied() ? 'check' : 'copy'));

  protected async copy(text: string): Promise<void> {
    await navigator.clipboard.writeText(text);
    this.copied.set(true);
  }
}
