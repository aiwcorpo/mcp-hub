import { HttpErrorResponse, HttpInterceptorFn } from '@angular/common/http';
import { inject } from '@angular/core';
import { catchError, throwError } from 'rxjs';
import { BrowserNavigation } from './browser-navigation';

export const SESSION_PATH = '/api/v1/session';

/** A 401 from the API means the session ended: sign in again and come back to this page. */
export const sessionExpiryInterceptor: HttpInterceptorFn = (req, next) => {
  const navigation = inject(BrowserNavigation);
  return next(req).pipe(
    catchError((error: unknown) => {
      if (
        error instanceof HttpErrorResponse &&
        error.status === 401 &&
        req.url.startsWith('/api/') &&
        !req.url.startsWith(SESSION_PATH)
      ) {
        navigation.assign('/auth/login?next=' + encodeURIComponent(navigation.currentPath()));
      }
      return throwError(() => error);
    }),
  );
};
