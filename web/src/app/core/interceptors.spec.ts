import { HttpClient, provideHttpClient, withInterceptors } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { BrowserNavigation } from './browser-navigation';
import { csrfInterceptor } from './csrf.interceptor';
import { sessionExpiryInterceptor } from './session-expiry.interceptor';
import { SessionStore } from './session.service';

describe('interceptors', () => {
  const assign = vi.fn();

  beforeEach(() => {
    assign.mockReset();
    TestBed.configureTestingModule({
      providers: [
        provideZonelessChangeDetection(),
        provideHttpClient(withInterceptors([csrfInterceptor, sessionExpiryInterceptor])),
        provideHttpClientTesting(),
        { provide: BrowserNavigation, useValue: { assign, currentPath: () => '/servers/a?x=1' } },
        { provide: SessionStore, useValue: { csrfToken: () => 'tok' } },
      ],
    });
  });

  it('sends the CSRF token on writes to the API only', () => {
    const http = TestBed.inject(HttpClient);
    const ctl = TestBed.inject(HttpTestingController);

    http.put('/api/v1/servers/a', {}).subscribe();
    expect(ctl.expectOne('/api/v1/servers/a').request.headers.get('X-CSRF-Token')).toBe('tok');

    http.get('/api/v1/servers').subscribe();
    expect(ctl.expectOne('/api/v1/servers').request.headers.has('X-CSRF-Token')).toBe(false);

    http.post('https://elsewhere.test/x', {}).subscribe();
    expect(ctl.expectOne('https://elsewhere.test/x').request.headers.has('X-CSRF-Token')).toBe(
      false,
    );
  });

  it('sends the browser to sign in again when the API answers 401', () => {
    const http = TestBed.inject(HttpClient);
    const ctl = TestBed.inject(HttpTestingController);
    http.get('/api/v1/servers').subscribe({ error: () => undefined });
    ctl.expectOne('/api/v1/servers').flush({}, { status: 401, statusText: 'Unauthorized' });
    expect(assign).toHaveBeenCalledWith('/auth/login?next=%2Fservers%2Fa%3Fx%3D1');
  });

  it('leaves the session probe alone', () => {
    const http = TestBed.inject(HttpClient);
    const ctl = TestBed.inject(HttpTestingController);
    http.get('/api/v1/session').subscribe({ error: () => undefined });
    ctl.expectOne('/api/v1/session').flush({}, { status: 401, statusText: 'Unauthorized' });
    expect(assign).not.toHaveBeenCalled();
  });
});
