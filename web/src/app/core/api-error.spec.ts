import { HttpErrorResponse } from '@angular/common/http';
import { errorCode, errorMessage } from './api-error';

describe('api error', () => {
  it('uses the sentence the API sends', () => {
    const e = new HttpErrorResponse({
      status: 422,
      error: { error: 'url must use https', code: 'invalid_url' },
    });
    expect(errorMessage(e)).toBe('url must use https');
    expect(errorCode(e)).toBe('invalid_url');
  });

  it('explains a network failure', () => {
    expect(errorMessage(new HttpErrorResponse({ status: 0 }))).toContain('does not answer');
  });

  it('names the status when the body is not the API error shape', () => {
    expect(errorMessage(new HttpErrorResponse({ status: 502, error: '<html>' }))).toBe(
      'The request failed with status 502.',
    );
    expect(errorCode(new HttpErrorResponse({ status: 502, error: '<html>' }))).toBe('');
  });
});
