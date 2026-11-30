import { HttpErrorResponse } from '@angular/common/http';

interface ValidationIssue {
  msg: unknown;
}

function validationMessage(issue: ValidationIssue): string {
  return String(issue.msg).replace(/^Value error, /, '');
}

export function errorText(error: unknown, fallback: string): string {
  if (!(error instanceof HttpErrorResponse)) return fallback;
  const detail = error.error?.detail;
  if (typeof detail === 'string') return detail;
  if (Array.isArray(detail)) return detail.map(validationMessage).join('; ');
  return fallback;
}
