import { Component, input } from '@angular/core';
import { RouterLink } from '@angular/router';
import { ClrDatagridModule, ClrDatagridSortOrder } from '@clr/angular/data/datagrid';
import { SeverityComparator } from '../../shared/comparators';
import { FINDING_STATUS_TEXT } from '../../shared/finding-status';
import { osvUrl } from '../../shared/format';
import { Finding, Target } from '../../shared/models';
import { SeverityLabel } from '../../shared/severity-label';
import { hasBeenMatched, NO_ADVISORY_DATA_TEXT } from '../../shared/target-matching';

@Component({
  selector: 'app-target-findings-tab',
  imports: [ClrDatagridModule, RouterLink, SeverityLabel],
  templateUrl: './target-findings-tab.html',
  styleUrl: './target-findings-tab.css',
})
export class TargetFindingsTab {
  readonly target = input.required<Target>();
  readonly findings = input.required<Finding[]>();
  readonly loading = input(false);

  protected readonly osvUrl = osvUrl;
  protected readonly hasBeenMatched = hasBeenMatched;
  protected readonly noAdvisoryDataText = NO_ADVISORY_DATA_TEXT;
  protected readonly statusText = FINDING_STATUS_TEXT;
  protected readonly descending = ClrDatagridSortOrder.DESC;
  protected readonly severityComparator = new SeverityComparator();
}
