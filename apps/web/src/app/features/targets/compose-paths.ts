import { HttpClient } from '@angular/common/http';
import { Component, computed, inject, linkedSignal, model, output, signal } from '@angular/core';
import { ClrIcon } from '@clr/angular/icon';
import { ClrModalModule } from '@clr/angular/modal';
import { firstValueFrom } from 'rxjs';
import { Target } from '../../shared/models';
import { inputValue } from '../../shared/dom-events';
import { errorText } from '../../shared/http-error';

const COMPOSE_PATH_PATTERN = /^\/[A-Za-z0-9._+@,:=*/-]*$/;
const MAX_PATHS = 20;

@Component({
  selector: 'app-compose-paths',
  imports: [ClrIcon, ClrModalModule],
  templateUrl: './compose-paths.html',
  styleUrl: './compose-paths.css',
})
export class ComposePaths {
  private readonly http = inject(HttpClient);

  readonly target = model<Target | null>(null);
  readonly saved = output<Target>();

  protected readonly maxPaths = MAX_PATHS;
  protected readonly inputValue = inputValue;
  protected readonly busy = signal(false);
  protected readonly error = signal<string | null>(null);
  protected readonly text = linkedSignal(() => (this.target()?.compose_paths ?? []).join('\n'));
  protected readonly paths = computed(() =>
    this.text()
      .split('\n')
      .map((line) => line.trim())
      .filter((line) => line !== ''),
  );
  protected readonly invalid = computed(() =>
    this.paths().filter((path) => !COMPOSE_PATH_PATTERN.test(path)),
  );
  protected readonly tooMany = computed(() => this.paths().length > MAX_PATHS);
  protected readonly canSave = computed(
    () => this.invalid().length === 0 && !this.tooMany() && !this.busy(),
  );

  protected async save(): Promise<void> {
    const target = this.target();
    if (!target) return;
    this.busy.set(true);
    this.error.set(null);
    try {
      const saved = await firstValueFrom(
        this.http.patch<Target>(`/api/targets/${target.id}`, { compose_paths: this.paths() }),
      );
      this.saved.emit(saved);
      this.busy.set(false);
      this.close();
    } catch (error) {
      this.busy.set(false);
      this.error.set(errorText(error, 'Could not save the compose paths.'));
    }
  }

  protected close(): void {
    if (this.busy()) return;
    this.target.set(null);
    this.error.set(null);
  }
}
