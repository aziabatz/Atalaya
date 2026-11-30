import { HttpClient } from '@angular/common/http';
import { Component, computed, inject, linkedSignal, model, output, signal } from '@angular/core';
import { ClrIcon } from '@clr/angular/icon';
import { ClrModalModule } from '@clr/angular/modal';
import { firstValueFrom } from 'rxjs';
import { Target } from '../../shared/models';
import { errorText } from '../../shared/http-error';
import { HostKey, isValidConnection, preferredFingerprint } from '../../shared/host-connection';
import { inputValue } from '../../shared/dom-events';
import { HostKeyChoice } from './host-key-choice';

type Step = 'details' | 'verify';

@Component({
  selector: 'app-edit-target',
  imports: [ClrIcon, ClrModalModule, HostKeyChoice],
  templateUrl: './edit-target.html',
  styleUrl: './edit-target.css',
})
export class EditTarget {
  private readonly http = inject(HttpClient);

  readonly target = model<Target | null>(null);
  readonly saved = output<Target>();

  protected readonly step = signal<Step>('details');
  protected readonly error = signal<string | null>(null);
  protected readonly busy = signal(false);

  protected readonly name = linkedSignal(() => this.target()?.name ?? '');
  protected readonly address = linkedSignal(() => this.target()?.address ?? '');
  protected readonly port = linkedSignal(() => this.target()?.port ?? 22);
  protected readonly user = linkedSignal(() => this.target()?.user ?? '');
  protected readonly addressOrPortChanged = computed(() => {
    const target = this.target();
    const addressChanged = this.address().trim() !== target?.address;
    const portChanged = this.port() !== target?.port;
    return addressChanged || portChanged;
  });
  protected readonly userChanged = computed(() => this.user() !== this.target()?.user);
  protected readonly currentFingerprint = computed(
    () => this.target()?.host_key_fingerprint ?? null,
  );
  protected readonly valid = computed(() =>
    isValidConnection({
      name: this.name(),
      address: this.address(),
      port: this.port(),
      user: this.user(),
    }),
  );

  protected readonly keys = signal<HostKey[]>([]);
  protected readonly fingerprint = signal<string | null>(null);
  protected readonly confirmed = signal(false);

  protected readonly text = inputValue;

  protected setPort(event: Event): void {
    this.port.set(Number(inputValue(event)));
  }

  protected next(): void {
    if (this.addressOrPortChanged()) this.toVerify();
    else this.save(null);
  }

  protected back(): void {
    this.error.set(null);
    this.step.set('details');
  }

  protected async toVerify(): Promise<void> {
    this.error.set(null);
    this.step.set('verify');
    this.keys.set([]);
    this.fingerprint.set(null);
    this.confirmed.set(false);
    try {
      const keys = await firstValueFrom(
        this.http.post<HostKey[]>('/api/targets/keyscan', {
          address: this.address().trim(),
          port: this.port(),
        }),
      );
      this.keys.set(keys);
      this.fingerprint.set(preferredFingerprint(keys));
    } catch (error) {
      this.error.set(errorText(error, 'Could not read the host keys.'));
    }
  }

  protected async save(fingerprint: string | null): Promise<void> {
    const target = this.target();
    if (!target) return;
    this.busy.set(true);
    this.error.set(null);
    try {
      const saved = await firstValueFrom(
        this.http.patch<Target>(`/api/targets/${target.id}`, {
          name: this.name().trim(),
          address: this.address().trim(),
          port: this.port(),
          user: this.user(),
          ...this.fingerprintChange(fingerprint),
        }),
      );
      this.saved.emit(saved);
      this.busy.set(false);
      this.close();
    } catch (error) {
      this.busy.set(false);
      this.error.set(errorText(error, 'Could not save the connection.'));
    }
  }

  private fingerprintChange(fingerprint: string | null): { host_key_fingerprint?: string } {
    if (!fingerprint) return {};
    return { host_key_fingerprint: fingerprint };
  }

  protected close(): void {
    if (this.busy()) return;
    this.target.set(null);
    this.step.set('details');
    this.error.set(null);
    this.keys.set([]);
  }
}
