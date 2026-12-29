import { provideHttpClient, withInterceptors, withNoXsrfProtection } from '@angular/common/http';
import {
  ApplicationConfig,
  provideBrowserGlobalErrorListeners,
  provideZonelessChangeDetection,
} from '@angular/core';
import {
  TitleStrategy,
  provideRouter,
  withComponentInputBinding,
  withInMemoryScrolling,
} from '@angular/router';
import { MAT_BUTTON_CONFIG } from '@angular/material/button';
import { provideApi } from './api/generated';
import { routes } from './app.routes';
import { csrfInterceptor } from './core/csrf.interceptor';
import { PageTitleStrategy } from './core/page-title.strategy';
import { sessionExpiryInterceptor } from './core/session-expiry.interceptor';

export const appConfig: ApplicationConfig = {
  providers: [
    provideBrowserGlobalErrorListeners(),
    provideZonelessChangeDetection(),
    provideRouter(
      routes,
      withComponentInputBinding(),
      withInMemoryScrolling({ scrollPositionRestoration: 'top' }),
    ),
    { provide: TitleStrategy, useClass: PageTitleStrategy },
    // The server checks X-CSRF-Token against the session, not Angular's cookie scheme.
    provideHttpClient(
      withNoXsrfProtection(),
      withInterceptors([csrfInterceptor, sessionExpiryInterceptor]),
    ),
    provideApi({ basePath: '/api/v1' }),
    // A busy button keeps focus (aria-disabled) instead of dropping it to <body>; handlers check busy.
    { provide: MAT_BUTTON_CONFIG, useValue: { disabledInteractive: true } },
  ],
};
