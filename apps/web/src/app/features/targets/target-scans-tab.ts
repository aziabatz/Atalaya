import { DatePipe, DecimalPipe } from '@angular/common';
import { Component, input } from '@angular/core';
import { ClrDatagridModule, ClrDatagridSortOrder } from '@clr/angular/data/datagrid';
import { scanDuration } from '../../shared/format';
import { Scan } from '../../shared/models';

@Component({
  selector: 'app-target-scans-tab',
  imports: [ClrDatagridModule, DatePipe, DecimalPipe],
  templateUrl: './target-scans-tab.html',
  styleUrl: './target-scans-tab.css',
})
export class TargetScansTab {
  readonly scans = input.required<Scan[]>();
  readonly loading = input(false);

  protected readonly descending = ClrDatagridSortOrder.DESC;
  protected readonly duration = scanDuration;
}
