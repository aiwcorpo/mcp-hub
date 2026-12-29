import { Injectable } from '@angular/core';

/** Wraps full-page navigations so that tests can observe them. */
@Injectable({ providedIn: 'root' })
export class BrowserNavigation {
  assign(url: string): void {
    window.location.assign(url);
  }

  currentPath(): string {
    return window.location.pathname + window.location.search;
  }
}
