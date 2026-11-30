import { Target } from './models';

export const NO_ADVISORY_DATA_TEXT = 'No advisory data';

export function hasBeenMatched(target: Target): boolean {
  return target.findings !== null;
}
