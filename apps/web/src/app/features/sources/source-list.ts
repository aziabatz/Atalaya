import { HttpClient, httpResource } from '@angular/common/http';
import { Component, computed, inject, signal } from '@angular/core';
import { ClrIcon } from '@clr/angular/icon';
import { Source, SourceUpdate } from '../../shared/models';
import { loadedItems } from '../../shared/resource';
import { SourceCard } from './source-card';

@Component({
  selector: 'app-source-list',
  imports: [ClrIcon, SourceCard],
  templateUrl: './source-list.html',
  styleUrl: './source-list.css',
})
export class SourceList {
  private readonly http = inject(HttpClient);

  protected readonly sources = httpResource<Source[]>(() => '/api/sources');
  protected readonly saving = signal<string | null>(null);
  protected readonly syncing = signal<string | null>(null);
  protected readonly saveError = signal<string | null>(null);

  protected readonly list = computed(() => loadedItems(this.sources));
  protected readonly error = computed(() => {
    if (this.sources.error()) return 'Could not load the sources.';
    return this.saveError();
  });
  protected readonly firstLoad = computed(
    () => this.sources.isLoading() && !this.sources.hasValue(),
  );

  protected sync(source: Source): void {
    this.syncing.set(source.id);
    this.saveError.set(null);
    this.http.post<Source>(`/api/sources/${source.id}/sync`, {}).subscribe({
      next: (saved) => {
        this.replaceSource(saved);
        this.syncing.set(null);
      },
      error: () => {
        this.saveError.set(`Could not sync ${source.name}.`);
        this.syncing.set(null);
      },
    });
  }

  protected save(source: Source, update: SourceUpdate): void {
    this.saving.set(source.id);
    this.saveError.set(null);
    this.http.patch<Source>(`/api/sources/${source.id}`, update).subscribe({
      next: (saved) => {
        this.replaceSource(saved);
        this.saving.set(null);
      },
      error: () => {
        this.saveError.set(`Could not save ${source.name}.`);
        this.saving.set(null);
        this.sources.reload();
      },
    });
  }

  private replaceSource(saved: Source): void {
    this.sources.value.update((sources) =>
      sources?.map((source) => (source.id === saved.id ? saved : source)),
    );
  }
}
