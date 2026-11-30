import { ClrDatagridComparatorInterface } from '@clr/angular/data/datagrid';
import { Severity, SEVERITY_RANK } from './models';

export class SeverityComparator implements ClrDatagridComparatorInterface<{ severity: Severity }> {
  compare(a: { severity: Severity }, b: { severity: Severity }): number {
    return SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity];
  }
}
