import {
  ChangeDetectionStrategy,
  Component,
  DOCUMENT,
  Injector,
  afterNextRender,
  inject,
  signal,
} from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { MatButtonModule } from '@angular/material/button';
import { NavigationEnd, Router, RouterLink, RouterLinkActive, RouterOutlet } from '@angular/router';
import { filter } from 'rxjs';
import { APP_NAME } from './core/page-title.strategy';
import { SessionStore } from './core/session.service';
import { ThemeService } from './core/theme.service';
import { LocaleSwitch } from './shared/locale-switch';
import { StateLine } from './shared/state-line';
import { ThemeSwitch } from './shared/theme-switch';

@Component({
  selector: 'app-root',
  imports: [
    RouterOutlet,
    RouterLink,
    RouterLinkActive,
    MatButtonModule,
    LocaleSwitch,
    StateLine,
    ThemeSwitch,
  ],
  templateUrl: './app.html',
  styleUrl: './app.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class App {
  protected readonly store = inject(SessionStore);
  protected readonly signedIn = signal(false);
  protected readonly appName = APP_NAME;
  private readonly document = inject(DOCUMENT);

  constructor() {
    // The switch is only in the signed-in header; the service has to start for the login screen too.
    inject(ThemeService);
    const router = inject(Router);
    const injector = inject(Injector);
    router.events
      .pipe(
        filter((event) => event instanceof NavigationEnd),
        takeUntilDestroyed(),
      )
      .subscribe((event) => {
        this.signedIn.set(this.store.session()?.authenticated === true);
        // Navigation 1 is the page load and keeps the browser's focus; later ones move it to the new content
        // instead of leaving it on a link that may no longer exist.
        if (event.id !== 1) {
          afterNextRender(() => this.focusMain(), { injector });
        }
      });
  }

  protected focusMain(): void {
    this.document.getElementById('main')?.focus();
  }
}
