import { inject } from '@angular/core';
import { CanActivateFn, Router } from '@angular/router';
import { SessionStore } from './session.service';

// inject() works only before the first await, so both dependencies are taken up front.
export const signedInGuard: CanActivateFn = async (_route, state) => {
  const store = inject(SessionStore);
  const router = inject(Router);
  const session = await store.load();
  if (session.authenticated) {
    return true;
  }
  return router.createUrlTree(['/login'], { queryParams: { next: state.url } });
};

export const adminGuard: CanActivateFn = async () => {
  const store = inject(SessionStore);
  const router = inject(Router);
  await store.load();
  return store.isAdmin() ? true : router.createUrlTree(['/servers']);
};

/**
 * For routes open to everybody, such as the not-found page: the session is read before the page shows, so a
 * signed-in user keeps the header and tabs. A failed request only means the page renders without them.
 */
export const sessionLoadedGuard: CanActivateFn = async () => {
  await inject(SessionStore)
    .load()
    .catch(() => null);
  return true;
};
