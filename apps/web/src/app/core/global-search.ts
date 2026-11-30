import { httpResource } from '@angular/common/http';
import { Component, ElementRef, computed, inject, signal, viewChild } from '@angular/core';
import { Router } from '@angular/router';
import { ClrIcon } from '@clr/angular/icon';
import { inputValue } from '../shared/dom-events';
import { Finding, isActive, PackageMatch, Target } from '../shared/models';
import { OsIcon } from '../shared/os-icon';
import { loadedItems } from '../shared/resource';
import { SeverityLabel } from '../shared/severity-label';
import {
  advisoryResults,
  installedPackageResults,
  MAX_RESULTS_PER_GROUP,
  SearchResult,
  SearchResultGroup,
  targetResults,
  vulnerablePackageResults,
} from './search-results';

const MIN_PACKAGE_TERM_LENGTH = 2;
const PACKAGE_SEARCH_DELAY_MS = 250;
const RESULT_ID_PREFIX = 'global-search-';

function isEditable(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  return target.isContentEditable || ['INPUT', 'TEXTAREA', 'SELECT'].includes(target.tagName);
}

function isSearchShortcut(event: KeyboardEvent): boolean {
  const withModifier = event.ctrlKey || event.metaKey;
  if (withModifier && event.key.toLowerCase() === 'k') return true;
  return event.key === '/' && !isEditable(event.target);
}

@Component({
  selector: 'app-global-search',
  imports: [ClrIcon, OsIcon, SeverityLabel],
  host: {
    '(document:keydown)': 'onDocumentKeydown($event)',
  },
  templateUrl: './global-search.html',
  styleUrl: './global-search.css',
})
export class GlobalSearch {
  private readonly router = inject(Router);
  private readonly input = viewChild.required<ElementRef<HTMLInputElement>>('input');

  protected readonly inputValue = inputValue;
  protected readonly query = signal('');
  protected readonly focused = signal(false);
  protected readonly activeIndex = signal(0);
  private readonly everFocused = signal(false);

  private readonly targets = httpResource<Target[]>(() =>
    this.everFocused() ? '/api/targets' : undefined,
  );
  private readonly findings = httpResource<Finding[]>(() =>
    this.everFocused() ? '/api/findings' : undefined,
  );

  private readonly packageTerm = signal('');
  private packageSearchTimer?: ReturnType<typeof setTimeout>;
  private readonly installedPackages = httpResource<PackageMatch[]>(() => {
    const packageTerm = this.packageTerm();
    if (packageTerm.length < MIN_PACKAGE_TERM_LENGTH) return undefined;
    return { url: '/api/packages', params: { q: packageTerm, limit: MAX_RESULTS_PER_GROUP } };
  });

  protected readonly trimmedQuery = computed(() => this.query().trim());
  private readonly term = computed(() => this.trimmedQuery().toLowerCase());

  protected readonly packagesPending = computed(() => {
    const query = this.trimmedQuery();
    if (query.length < MIN_PACKAGE_TERM_LENGTH) return false;
    return this.packageTerm() !== query || this.installedPackages.isLoading();
  });

  protected readonly open = computed(() => this.focused() && this.term().length > 0);
  protected readonly loading = computed(
    () => !this.targets.hasValue() || !this.findings.hasValue(),
  );

  private readonly settledInstalledPackages = computed(() => {
    if (this.packagesPending()) return [];
    return loadedItems(this.installedPackages);
  });

  protected readonly groups = computed<SearchResultGroup[]>(() => {
    const term = this.term();
    if (!term || this.loading()) return [];
    const activeFindings = loadedItems(this.findings).filter(isActive);
    const groups: SearchResultGroup[] = [
      { name: 'Targets', results: targetResults(loadedItems(this.targets), term) },
      { name: 'Advisories', results: advisoryResults(activeFindings, term) },
      { name: 'Vulnerable packages', results: vulnerablePackageResults(activeFindings, term) },
      { name: 'Packages', results: installedPackageResults(this.settledInstalledPackages()) },
    ];
    return groups.filter((group) => group.results.length > 0);
  });

  protected readonly allResults = computed(() => this.groups().flatMap((group) => group.results));

  protected readonly activeDescendant = computed(() => {
    if (!this.open() || !this.allResults().length) return null;
    return this.resultId(this.activeIndex());
  });

  protected indexOf(result: SearchResult): number {
    return this.allResults().indexOf(result);
  }

  protected resultId(index: number): string {
    return RESULT_ID_PREFIX + index;
  }

  protected onFocus(): void {
    this.focused.set(true);
    if (this.everFocused()) {
      this.targets.reload();
      this.findings.reload();
    }
    this.everFocused.set(true);
  }

  protected onInput(value: string): void {
    this.query.set(value);
    this.activeIndex.set(0);
    clearTimeout(this.packageSearchTimer);
    this.packageSearchTimer = setTimeout(
      () => this.packageTerm.set(value.trim()),
      PACKAGE_SEARCH_DELAY_MS,
    );
  }

  protected onKeydown(event: KeyboardEvent): void {
    const count = this.allResults().length;
    switch (event.key) {
      case 'ArrowDown':
        event.preventDefault();
        if (count) this.activeIndex.update((index) => (index + 1) % count);
        break;
      case 'ArrowUp':
        event.preventDefault();
        if (count) this.activeIndex.update((index) => (index - 1 + count) % count);
        break;
      case 'Enter': {
        const result = this.allResults()[this.activeIndex()];
        if (result) this.go(result);
        break;
      }
      case 'Escape':
        this.query.set('');
        this.input().nativeElement.blur();
        break;
    }
  }

  protected onDocumentKeydown(event: KeyboardEvent): void {
    if (!isSearchShortcut(event)) return;
    event.preventDefault();
    this.input().nativeElement.focus();
    this.input().nativeElement.select();
  }

  protected go(result: SearchResult): void {
    this.router.navigate([result.link.path], { queryParams: result.link.query });
    this.query.set('');
    this.input().nativeElement.blur();
  }
}
