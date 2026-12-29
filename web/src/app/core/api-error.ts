import { HttpErrorResponse } from '@angular/common/http';

/**
 * The sentence to show for a failed API call. The hub answers with an English sentence in `error`; it is shown as
 * it comes, since the codes alone do not carry the detail an administrator needs (which URL, which step).
 */
export function errorMessage(error: unknown): string {
  if (error instanceof HttpErrorResponse) {
    const body: unknown = error.error;
    if (body && typeof body === 'object' && 'error' in body && typeof body.error === 'string') {
      return body.error;
    }
    if (error.status === 0) {
      return $localize`:@@error.network:The hub does not answer. Check the connection and try again.`;
    }
    return $localize`:@@error.status:The request failed with status ${error.status}:status:.`;
  }
  return error instanceof Error ? error.message : $localize`:@@error.unknown:Something went wrong.`;
}

/** The `code` field of an API error, for example `invalid_url`. */
export function errorCode(error: unknown): string {
  if (error instanceof HttpErrorResponse) {
    const body: unknown = error.error;
    if (body && typeof body === 'object' && 'code' in body && typeof body.code === 'string') {
      return body.code;
    }
  }
  return '';
}
