import { Component, input, model } from '@angular/core';
import { HostKey } from '../../shared/host-connection';

@Component({
  selector: 'app-host-key-choice',
  templateUrl: './host-key-choice.html',
  styleUrl: './host-key-choice.css',
})
export class HostKeyChoice {
  readonly keys = input.required<HostKey[]>();
  readonly radioName = input.required<string>();
  readonly currentFingerprint = input<string | null>(null);
  readonly fingerprint = model<string | null>(null);
  readonly confirmed = model(false);

  protected choose(fingerprint: string): void {
    this.confirmed.set(false);
    this.fingerprint.set(fingerprint);
  }
}
