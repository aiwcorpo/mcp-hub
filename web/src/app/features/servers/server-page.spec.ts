import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { Server, Tool } from '../../api/generated';
import { SessionStore } from '../../core/session.service';
import { button, text } from '../../../testing/dom';
import { ServerPage } from './server-page';

const server: Server = {
  id: 'sample',
  displayName: 'Sample',
  url: 'https://sample.test/mcp',
  credentialKind: 'pat',
  createdBy: 'admin',
  createdAt: '2026-01-01T00:00:00Z',
  updatedAt: '2026-01-01T00:00:00Z',
  role: 'destructive',
  connected: true,
  groups: {
    read: 'mcp-sample-read',
    write: 'mcp-sample-write',
    destructive: 'mcp-sample-destructive',
  },
};

const wipe: Tool = {
  name: 'wipe',
  description: 'Deletes things',
  annotations: { destructiveHint: true },
  proposedClass: 'destructive',
  class: 'destructive',
  overridden: false,
  pending: false,
  firstSeen: '2026-01-01T00:00:00Z',
  lastSeen: '2026-01-01T00:00:00Z',
};

describe('ServerPage', () => {
  let ctl: HttpTestingController;
  let fixture: ComponentFixture<ServerPage>;
  const el = () => fixture.nativeElement as HTMLElement;

  async function settle() {
    await new Promise((resolve) => setTimeout(resolve));
    await fixture.whenStable();
    fixture.detectChanges();
  }

  beforeEach(async () => {
    TestBed.configureTestingModule({
      providers: [
        provideZonelessChangeDetection(),
        provideHttpClient(),
        provideHttpClientTesting(),
        provideRouter([]),
        { provide: SessionStore, useValue: { isAdmin: () => true, csrfToken: () => '' } },
      ],
    });
    ctl = TestBed.inject(HttpTestingController);
    fixture = TestBed.createComponent(ServerPage);
    fixture.componentRef.setInput('id', 'sample');
    fixture.detectChanges();
    ctl.expectOne('/api/v1/servers/sample').flush(server);
    await settle();
    ctl.expectOne('/api/v1/servers/sample/tools').flush({ items: [wipe] });
    await settle();
  });

  afterEach(() => ctl.verify());

  it('shows the three group names to create', () => {
    const text = el().textContent ?? '';
    for (const name of ['mcp-sample-read', 'mcp-sample-write', 'mcp-sample-destructive']) {
      expect(text).toContain(name);
    }
  });

  it('saves a class chosen for a tool', async () => {
    const select = el().querySelector<HTMLSelectElement>('select')!;
    select.value = 'write';
    select.dispatchEvent(new Event('change'));
    const req = ctl.expectOne('/api/v1/servers/sample/tools/wipe/class');
    expect(req.request.method).toBe('PUT');
    expect(req.request.body).toEqual({ class: 'write' });
    req.flush({ ...wipe, class: 'write', overridden: true });
    await settle();
    expect(el().textContent).toContain('set by admin');
  });

  it('shows every step of a failed test and the first failure in words', async () => {
    button('Run test', el()).click();
    ctl.expectOne('/api/v1/servers/sample/test').flush({
      ok: false,
      toolCount: 0,
      failure: 'tls: certificate signed by an unknown authority',
      steps: [
        { name: 'dns', status: 'ok', message: 'resolved to 10.0.0.5', durationMs: 3 },
        {
          name: 'tls',
          status: 'failed',
          message: 'certificate signed by an unknown authority',
          durationMs: 8,
        },
        { name: 'intermediary_token', status: 'skipped', message: '', durationMs: 0 },
        { name: 'initialize', status: 'skipped', message: '', durationMs: 0 },
        { name: 'tools_list', status: 'skipped', message: '', durationMs: 0 },
      ],
    });
    await settle();
    ctl.expectOne('/api/v1/servers/sample/tools').flush({ items: [wipe] });
    await settle();
    const rows = [...el().querySelectorAll('table.steps tbody tr')].map((r) => text(r));
    expect(rows).toHaveLength(5);
    expect(rows[1]).toContain('TLS Failed certificate signed by an unknown authority');
    expect(rows[2]).toContain('Skipped');
    expect(text(el())).toContain('tls: certificate signed by an unknown authority');
  });
});
