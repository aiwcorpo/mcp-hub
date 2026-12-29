import { provideZonelessChangeDetection } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import {
  ActivatedRouteSnapshot,
  provideRouter,
  RouterStateSnapshot,
  UrlTree,
} from '@angular/router';
import { adminGuard, signedInGuard } from './guards';
import { SessionStore } from './session.service';

describe('guards', () => {
  const route = {} as ActivatedRouteSnapshot;
  const state = { url: '/servers/a' } as RouterStateSnapshot;

  function setup(authenticated: boolean, admin: boolean) {
    TestBed.configureTestingModule({
      providers: [
        provideZonelessChangeDetection(),
        provideRouter([]),
        {
          provide: SessionStore,
          useValue: { load: () => Promise.resolve({ authenticated }), isAdmin: () => admin },
        },
      ],
    });
  }

  it('sends a signed-out user to the login page with the target path', async () => {
    setup(false, false);
    const result = await TestBed.runInInjectionContext(() => signedInGuard(route, state));
    expect(result instanceof UrlTree).toBe(true);
    expect(String(result)).toBe('/login?next=%2Fservers%2Fa');
  });

  it('lets a signed-in user through', async () => {
    setup(true, false);
    expect(await TestBed.runInInjectionContext(() => signedInGuard(route, state))).toBe(true);
  });

  it('sends a non-admin back to the servers list', async () => {
    setup(true, false);
    const result = await TestBed.runInInjectionContext(() => adminGuard(route, state));
    expect(String(result)).toBe('/servers');
  });
});
