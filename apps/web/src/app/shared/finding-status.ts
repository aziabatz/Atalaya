import { FindingStatus } from './models';

export const FINDING_STATUS_TEXT: Record<FindingStatus, string> = {
  open: 'Open',
  acknowledged: 'Acknowledged',
  ignored: 'Ignored',
  fixed: 'Fixed',
};
