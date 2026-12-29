import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { Server } from '../../api/generated';
import { BrowserNavigation } from '../../core/browser-navigation';
import { button, text } from '../../../testing/dom';
import { ConnectionsPage } from './connections-page';

function server(id: string, kind: Server['credentialKind'], connected: boolean): Server {
  return {
    id,
    displayName: id.toUpperCase(),
    url: `https://${id}.test/mcp`,
    credentialKind: kind,
    createdBy: 'admin',
    createdAt: '2026-01-01T00:00:00Z',
    updatedAt: '2026-01-01T00:00:00Z',
    role: 'read',
    connected,
  };
}

describe('ConnectionsPage', () => {
  const assign = vi.fn();
  let ctl: HttpTestingController;
  let fixture: ComponentFixture<ConnectionsPage>;

  async function open(servers: Server[], query?: string) {
    TestBed.configureTestingModule({
      providers: [
        provideZonelessChangeDetection(),
        provideHttpClient(),
        provideHttpClientTesting(),
        provideRouter([]),
        { provide: BrowserNavigation, useValue: { assign, currentPath: () => '/' } },
      ],
    });
    ctl = TestBed.inject(HttpTestingController);
    fixture = TestBed.createComponent(ConnectionsPage);
    if (query) {
      fixture.componentRef.setInput('oauth', query);
    }
    fixture.detectChanges();
    ctl.expectOne('/api/v1/servers').flush({ items: servers });
    ctl.expectOne('/api/v1/connections').flush({ items: [] });
    await settle();
  }

  async function settle() {
    await new Promise((resolve) => setTimeout(resolve));
    await fixture.whenStable();
    fixture.detectChanges();
  }

  const el = () => fixture.nativeElement as HTMLElement;

  beforeEach(() => assign.mockReset());
  afterEach(() => ctl.verify());

  it('lists servers that need a credential and skips the others', async () => {
    await open([
      server('pat1', 'pat', false),
      server('oa', 'oauth', true),
      server('open', 'none', false),
    ]);
    const names = [...el().querySelectorAll('tbody th')].map((h) => text(h));
    expect(names).toEqual(['PAT1', 'OA']);
    expect(text(el())).toContain('Connected');
  });

  it('stores a pasted token and clears the field', async () => {
    await open([server('pat1', 'pat', false)]);
    button('Paste token (PAT1)', el()).click();
    await settle();
    const input = el().querySelector<HTMLInputElement>('input[type=password]')!;
    input.value = 'ghp_secret';
    input.dispatchEvent(new Event('input'));
    await settle();
    el().querySelector<HTMLFormElement>('form')!.dispatchEvent(new Event('submit'));

    const put = ctl.expectOne('/api/v1/servers/pat1/credential');
    expect(put.request.method).toBe('PUT');
    expect(put.request.body).toEqual({ token: 'ghp_secret' });
    put.flush({ kind: 'pat', connected: true });
    await settle();
    ctl.expectOne('/api/v1/servers').flush({ items: [server('pat1', 'pat', true)] });
    ctl.expectOne('/api/v1/connections').flush({ items: [] });
    await settle();
    fixture.detectChanges();

    expect(el().querySelector('input[type=password]')).toBeNull();
    expect(text(document.body)).toContain('The token for PAT1 is stored in the vault.');
  });

  it('sends the browser to the authorization server to connect OAuth', async () => {
    await open([server('oa', 'oauth', false)]);
    button('Connect (OA)', el()).click();
    const req = ctl.expectOne('/api/v1/servers/oa/oauth/authorize');
    expect(req.request.method).toBe('POST');
    req.flush({ authorizationUrl: 'https://idp.test/authorize?state=x' });
    await settle();
    expect(assign).toHaveBeenCalledWith('https://idp.test/authorize?state=x');
    ctl.expectOne('/api/v1/servers').flush({ items: [] });
    ctl.expectOne('/api/v1/connections').flush({ items: [] });
  });

  it('disconnects an account', async () => {
    await open([server('oa', 'oauth', true)]);
    button('Disconnect (OA)', el()).click();
    const del = ctl.expectOne('/api/v1/servers/oa/credential');
    expect(del.request.method).toBe('DELETE');
    del.flush(null, { status: 204, statusText: 'No Content' });
    await settle();
    ctl.expectOne('/api/v1/servers').flush({ items: [server('oa', 'oauth', false)] });
    ctl.expectOne('/api/v1/connections').flush({ items: [] });
  });

  it('opens the token form of the server the page was opened for', async () => {
    TestBed.resetTestingModule();
    TestBed.configureTestingModule({
      providers: [
        provideZonelessChangeDetection(),
        provideHttpClient(),
        provideHttpClientTesting(),
        provideRouter([]),
        { provide: BrowserNavigation, useValue: { assign, currentPath: () => '/' } },
      ],
    });
    ctl = TestBed.inject(HttpTestingController);
    fixture = TestBed.createComponent(ConnectionsPage);
    fixture.componentRef.setInput('id', 'pat1');
    fixture.detectChanges();
    ctl.expectOne('/api/v1/servers').flush({ items: [server('pat1', 'pat', false)] });
    ctl.expectOne('/api/v1/connections').flush({ items: [] });
    await settle();
    expect(el().querySelector('input[type=password]')).not.toBeNull();
  });

  it('tells how the OAuth round trip ended', async () => {
    await open([server('oa', 'oauth', true)], 'denied');
    expect(el().textContent).toContain('refused the request');
  });
});
