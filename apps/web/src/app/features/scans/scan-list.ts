import { DatePipe, DecimalPipe } from '@angular/common';
import { httpResource } from '@angular/common/http';
import { Component, computed } from '@angular/core';
import { RouterLink } from '@angular/router';
import { ClrDatagridModule, ClrDatagridSortOrder } from '@clr/angular/data/datagrid';
import { ClrIcon } from '@clr/angular/icon';
import { Scan } from '../../shared/models';
import { scanDuration } from '../../shared/format';
import { loadedItems } from '../../shared/resource';

@Component({
  selector: 'app-scan-list',
  imports: [ClrDatagridModule, ClrIcon, DatePipe, DecimalPipe, RouterLink],
  templateUrl: './scan-list.html',
  styleUrl: './scan-list.css',
})
export class ScanList {
  protected readonly descending = ClrDatagridSortOrder.DESC;
  protected readonly scans = httpResource<Scan[]>(() => '/api/scans');
  protected readonly list = computed(() => loadedItems(this.scans));

  protected readonly duration = scanDuration;
}
