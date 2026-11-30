import { Target } from './models';

export const NOT_MATCHED_YET_TEXT = 'Not matched yet';

export function hasBeenMatched(target: Target): boolean {
  return target.findings !== null;
}
