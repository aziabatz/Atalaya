import { HttpClient, httpResource } from '@angular/common/http';
import { Component, computed, inject, model, output, signal } from '@angular/core';
import { ClrIcon } from '@clr/angular/icon';
import { ClrModalModule } from '@clr/angular/modal';
import { firstValueFrom } from 'rxjs';
import { HostKey, isValidConnection, preferredFingerprint } from '../../shared/host-connection';
import { errorText } from '../../shared/http-error';
import { Group, Scan, Target } from '../../shared/models';
import { loadedItems } from '../../shared/resource';
import { FirstScanResult } from './first-scan-result';
import { HostKeyChoice } from './host-key-choice';
import { PrepareHostStep, SetupCommand } from './prepare-host-step';
import { TargetDetailsForm } from './target-details-form';
import { WizardSteps } from './wizard-steps';

type Step = 'details' | 'prepare' | 'verify' | 'done';

const STEPS: { id: Step; title: string }[] = [
  { id: 'details', title: 'Details' },
  { id: 'prepare', title: 'Prepare host' },
  { id: 'verify', title: 'Verify' },
  { id: 'done', title: 'First scan' },
];

const DEFAULT_PORT = 22;
const DEFAULT_USER = 'atalaya';

@Component({
  selector: 'app-add-target',
  imports: [
    ClrIcon,
    ClrModalModule,
    FirstScanResult,
    HostKeyChoice,
    PrepareHostStep,
    TargetDetailsForm,
    WizardSteps,
  ],
  templateUrl: './add-target.html',
  styleUrl: './add-target.css',
})
export class AddTarget {
  private readonly http = inject(HttpClient);

  readonly open = model(false);
  readonly added = output<void>();

  protected readonly steps = STEPS;
  protected readonly step = signal<Step>('details');
  protected readonly stepIndex = computed(() => STEPS.findIndex((step) => step.id === this.step()));
  protected readonly error = signal<string | null>(null);
  protected readonly busy = signal(false);
  protected readonly copied = signal(false);

  protected readonly name = signal('');
  protected readonly address = signal('');
  protected readonly port = signal(DEFAULT_PORT);
  protected readonly user = signal(DEFAULT_USER);
  protected readonly groupIds = signal<string[]>([]);
  private readonly groups = httpResource<Group[]>(() => (this.open() ? '/api/groups' : undefined));
  protected readonly groupList = computed(() => loadedItems(this.groups));
  protected readonly detailsValid = computed(() =>
    isValidConnection({
      name: this.name(),
      address: this.address(),
      port: this.port(),
      user: this.user(),
    }),
  );

  protected readonly setup = signal<SetupCommand | null>(null);
  protected readonly keys = signal<HostKey[]>([]);
  protected readonly fingerprint = signal<string | null>(null);
  protected readonly confirmed = signal(false);
  protected readonly scan = signal<Scan | null>(null);

  protected go(step: Step): void {
    this.error.set(null);
    this.step.set(step);
  }

  protected async toPrepare(): Promise<void> {
    this.go('prepare');
    this.setup.set(null);
    this.copied.set(false);
    try {
      const setup = await firstValueFrom(
        this.http.get<SetupCommand>('/api/ssh/setup-command', { params: { user: this.user() } }),
      );
      this.setup.set(setup);
    } catch (error) {
      this.error.set(errorText(error, 'Could not build the setup command.'));
    }
  }

  protected async toVerify(): Promise<void> {
    this.go('verify');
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

  protected async submit(): Promise<void> {
    this.busy.set(true);
    this.error.set(null);
    let target: Target;
    try {
      target = await firstValueFrom(
        this.http.post<Target>('/api/targets', {
          name: this.name().trim(),
          address: this.address().trim(),
          port: this.port(),
          user: this.user(),
          host_key_fingerprint: this.fingerprint(),
          group_ids: this.groupIds(),
        }),
      );
    } catch (error) {
      this.busy.set(false);
      this.error.set(errorText(error, 'Could not add the host.'));
      return;
    }
    this.added.emit();
    this.step.set('done');
    try {
      this.scan.set(await firstValueFrom(this.http.post<Scan>(`/api/targets/${target.id}/scan`, {})));
    } catch (error) {
      this.error.set(errorText(error, 'The host was added, but the scan request failed.'));
    }
    this.busy.set(false);
    this.added.emit();
  }

  protected close(): void {
    if (this.busy()) return;
    this.open.set(false);
    this.step.set('details');
    this.error.set(null);
    this.name.set('');
    this.address.set('');
    this.port.set(DEFAULT_PORT);
    this.user.set(DEFAULT_USER);
    this.groupIds.set([]);
    this.setup.set(null);
    this.keys.set([]);
    this.scan.set(null);
  }
}
