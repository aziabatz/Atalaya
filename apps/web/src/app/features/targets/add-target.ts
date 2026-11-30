import { HttpClient, httpResource } from '@angular/common/http';
import { Component, computed, inject, model, output, signal } from '@angular/core';
import { ClrIcon } from '@clr/angular/icon';
import { ClrModalModule } from '@clr/angular/modal';
import { firstValueFrom } from 'rxjs';
import {
  fingerprintsIn,
  HostKey,
  isValidLocation,
  isValidUser,
  preferredFingerprint,
} from '../../shared/host-connection';
import { errorText } from '../../shared/http-error';
import { Group, Scan, Target } from '../../shared/models';
import { loadedItems } from '../../shared/resource';
import { AtalayaUserAccess } from './atalaya-user-access';
import { ExistingAccountAccess, LoginMethod } from './existing-account-access';
import { FirstScanResult } from './first-scan-result';
import { TargetDetailsForm } from './target-details-form';
import { WizardSteps } from './wizard-steps';

type Step = 'host' | 'access' | 'result';
type Account = 'atalaya' | 'existing';
type LoadState = 'loading' | 'ready' | 'failed';

interface LoginCredentials {
  password?: string;
  private_key?: string;
}

const STEPS: { id: Step; title: string }[] = [
  { id: 'host', title: 'Host' },
  { id: 'access', title: 'Access' },
  { id: 'result', title: 'Result' },
];

const ACCOUNTS: { value: Account; text: string }[] = [
  { value: 'atalaya', text: 'Create the atalaya user (recommended)' },
  { value: 'existing', text: 'Use an existing account' },
];

const DEFAULT_PORT = 22;
const ATALAYA_USER = 'atalaya';

@Component({
  selector: 'app-add-target',
  imports: [
    AtalayaUserAccess,
    ClrIcon,
    ClrModalModule,
    ExistingAccountAccess,
    FirstScanResult,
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
  protected readonly accounts = ACCOUNTS;
  protected readonly step = signal<Step>('host');
  protected readonly stepIndex = computed(() => STEPS.findIndex((step) => step.id === this.step()));
  protected readonly error = signal<string | null>(null);
  protected readonly busy = signal(false);

  protected readonly name = signal('');
  protected readonly address = signal('');
  protected readonly port = signal(DEFAULT_PORT);
  protected readonly groupIds = signal<string[]>([]);
  private readonly groups = httpResource<Group[]>(() => (this.open() ? '/api/groups' : undefined));
  protected readonly groupList = computed(() => loadedItems(this.groups));
  protected readonly locationValid = computed(() =>
    isValidLocation({ name: this.name(), address: this.address(), port: this.port() }),
  );

  protected readonly accessState = signal<LoadState>('loading');
  protected readonly setupCommand = signal('');
  protected readonly keys = signal<HostKey[]>([]);
  protected readonly account = signal<Account>('atalaya');

  protected readonly commandOutput = signal('');
  protected readonly matchingFingerprint = computed(() => {
    const printed = fingerprintsIn(this.commandOutput());
    return preferredFingerprint(this.keys().filter((key) => printed.includes(key.fingerprint)));
  });

  protected readonly chosenFingerprint = signal<string | null>(null);
  protected readonly fingerprintConfirmed = signal(false);
  protected readonly existingUser = signal('');
  protected readonly loginMethod = signal<LoginMethod>('password');
  protected readonly secret = signal('');

  private readonly user = computed(() =>
    this.account() === 'atalaya' ? ATALAYA_USER : this.existingUser(),
  );
  private readonly verifiedFingerprint = computed(() => {
    if (this.account() === 'atalaya') return this.matchingFingerprint();
    return this.fingerprintConfirmed() ? this.chosenFingerprint() : null;
  });
  private readonly loginReady = computed(() => {
    if (this.account() === 'atalaya') return true;
    return this.loginMethod() === 'already-authorized' || this.secret() !== '';
  });
  protected readonly canConnect = computed(
    () =>
      this.accessState() === 'ready' &&
      this.verifiedFingerprint() !== null &&
      isValidUser(this.user()) &&
      this.loginReady() &&
      !this.busy(),
  );

  protected readonly scan = signal<Scan | null>(null);
  private latestAccessRequest = 0;

  protected backToHost(): void {
    this.ignorePendingAccessRequest();
    this.error.set(null);
    this.secret.set('');
    this.step.set('host');
  }

  protected async toAccess(): Promise<void> {
    const request = this.ignorePendingAccessRequest();
    this.step.set('access');
    this.error.set(null);
    this.accessState.set('loading');
    this.forgetHostKeysAndLogin();
    try {
      const [setup, keys] = await Promise.all([
        firstValueFrom(this.http.get<{ command: string }>('/api/ssh/setup-command')),
        firstValueFrom(
          this.http.post<HostKey[]>('/api/targets/keyscan', {
            address: this.address().trim(),
            port: this.port(),
          }),
        ),
      ]);
      if (request !== this.latestAccessRequest) return;
      this.setupCommand.set(setup.command);
      this.keys.set(keys);
      this.chosenFingerprint.set(preferredFingerprint(keys));
      this.accessState.set('ready');
    } catch (error) {
      if (request !== this.latestAccessRequest) return;
      this.error.set(errorText(error, 'Could not reach the host.'));
      this.accessState.set('failed');
    }
  }

  protected chooseAccount(account: Account): void {
    this.error.set(null);
    this.secret.set('');
    this.loginMethod.set('password');
    this.account.set(account);
  }

  protected async connectAndAdd(): Promise<void> {
    this.busy.set(true);
    this.error.set(null);
    try {
      await this.checkAccess();
      this.useAuthorizedKeyFromNowOn();
      const target = await this.createTarget();
      this.added.emit();
      this.step.set('result');
      await this.runFirstScan(target);
      this.added.emit();
    } catch (error) {
      this.error.set(errorText(error, 'Could not add the host.'));
    } finally {
      this.busy.set(false);
    }
  }

  private ignorePendingAccessRequest(): number {
    this.latestAccessRequest += 1;
    return this.latestAccessRequest;
  }

  private checkAccess(): Promise<void> {
    return firstValueFrom(
      this.http.post<void>('/api/targets/check-access', {
        ...this.connection(),
        ...this.credentials(),
      }),
    );
  }

  private createTarget(): Promise<Target> {
    return firstValueFrom(
      this.http.post<Target>('/api/targets', {
        ...this.connection(),
        name: this.name().trim(),
        group_ids: this.groupIds(),
      }),
    );
  }

  private async runFirstScan(target: Target): Promise<void> {
    try {
      this.scan.set(
        await firstValueFrom(this.http.post<Scan>(`/api/targets/${target.id}/scan`, {})),
      );
    } catch (error) {
      this.error.set(errorText(error, 'The host was added, but the scan request failed.'));
    }
  }

  private connection(): object {
    return {
      address: this.address().trim(),
      port: this.port(),
      user: this.user(),
      host_key_fingerprint: this.verifiedFingerprint(),
    };
  }

  private credentials(): LoginCredentials {
    if (this.account() === 'atalaya') return {};
    switch (this.loginMethod()) {
      case 'password':
        return { password: this.secret() };
      case 'private-key':
        return { private_key: this.secret() };
      case 'already-authorized':
        return {};
    }
  }

  private useAuthorizedKeyFromNowOn(): void {
    this.secret.set('');
    this.loginMethod.set('already-authorized');
  }

  private forgetHostKeysAndLogin(): void {
    this.keys.set([]);
    this.commandOutput.set('');
    this.chosenFingerprint.set(null);
    this.fingerprintConfirmed.set(false);
    this.loginMethod.set('password');
    this.secret.set('');
  }

  protected close(): void {
    if (this.busy()) return;
    this.ignorePendingAccessRequest();
    this.open.set(false);
    this.step.set('host');
    this.error.set(null);
    this.name.set('');
    this.address.set('');
    this.port.set(DEFAULT_PORT);
    this.groupIds.set([]);
    this.account.set('atalaya');
    this.existingUser.set('');
    this.forgetHostKeysAndLogin();
    this.scan.set(null);
  }
}
