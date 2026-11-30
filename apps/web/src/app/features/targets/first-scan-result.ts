import { DecimalPipe } from '@angular/common';
import { Component, computed, input, output } from '@angular/core';
import { RouterLink } from '@angular/router';
import { ClrIcon } from '@clr/angular/icon';
import { Scan } from '../../shared/models';

@Component({
  selector: 'app-first-scan-result',
  imports: [ClrIcon, DecimalPipe, RouterLink],
  templateUrl: './first-scan-result.html',
  styleUrl: './first-scan-result.css',
})
export class FirstScanResult {
  readonly busy = input.required<boolean>();
  readonly scan = input.required<Scan | null>();
  readonly name = input.required<string>();
  readonly user = input.required<string>();
  readonly leave = output<void>();

  protected readonly keyNotAuthorized = computed(() => {
    const error = this.scan()?.error;
    return Boolean(error && error.includes('Permission denied'));
  });
}
