import { DatePipe } from '@angular/common';
import { Component, input } from '@angular/core';
import { RouterLink } from '@angular/router';
import { ClrIcon } from '@clr/angular/icon';
import { Scan } from '../../shared/models';

@Component({
  selector: '[app-latest-scans-card]',
  imports: [ClrIcon, DatePipe, RouterLink],
  templateUrl: './latest-scans-card.html',
  styleUrl: './latest-scans-card.css',
})
export class LatestScansCard {
  readonly scans = input.required<Scan[]>();

  protected statusIcon(scan: Scan): string {
    return scan.status === 'ok' ? 'check-circle' : 'error-standard';
  }

  protected statusColor(scan: Scan): string {
    return scan.status === 'ok' ? 'success' : 'danger';
  }
}
