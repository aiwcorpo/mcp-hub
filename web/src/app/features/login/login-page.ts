import { ChangeDetectionStrategy, Component, OnInit, inject, input, signal } from '@angular/core';
import { MatButtonModule } from '@angular/material/button';
import { Router } from '@angular/router';
import { APP_NAME } from '../../core/page-title.strategy';
import { SessionStore } from '../../core/session.service';
import { LocaleSwitch } from '../../shared/locale-switch';
import { ThemeSwitch } from '../../shared/theme-switch';

@Component({
  selector: 'app-login-page',
  imports: [MatButtonModule, LocaleSwitch, ThemeSwitch],
  template: `
    <section class="login" aria-labelledby="login-title">
      <h1 id="login-title">{{ appName }}</h1>
      @if (loaded()) {
        @if (localLogin()) {
          <p class="muted" i18n="@@login.local">
            No identity provider is configured yet. Sign in with the bootstrap administrator
            account.
          </p>
        } @else {
          <p class="muted" i18n="@@login.text">Sign in with your company account.</p>
        }
        <a mat-flat-button class="login-button" [href]="loginHref()" i18n="@@login.button"
          >Continue</a
        >
      } @else {
        <p class="muted" role="status" i18n="@@login.loading">Loading...</p>
      }
      <div class="prefs">
        <app-locale-switch />
        <app-theme-switch />
      </div>
    </section>
  `,
  styles: `
    .login {
      display: grid;
      align-content: center;
      justify-items: start;
      gap: 14px;
      width: min(320px, 100%);
      min-height: min(60vh, 520px);
      margin: 0 auto;
    }
    h1 {
      font-size: 18px;
    }
    .login-button {
      width: 100%;
      margin-top: 4px;
    }
    /* Pulls the text buttons back by their inner padding so their labels line up with the heading. */
    .prefs {
      display: flex;
      flex-wrap: wrap;
      gap: 0 8px;
      margin-inline-start: -12px;
    }
  `,
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class LoginPage implements OnInit {
  private readonly store = inject(SessionStore);
  private readonly router = inject(Router);

  readonly next = input('/servers');
  protected readonly appName = APP_NAME;
  protected readonly loaded = signal(false);
  protected readonly localLogin = signal(false);
  protected readonly loginHref = signal('/auth/login');

  async ngOnInit(): Promise<void> {
    const session = await this.store.load(true);
    if (session.authenticated) {
      await this.router.navigateByUrl(this.next());
      return;
    }
    this.localLogin.set(session.localLogin);
    this.loginHref.set(`${session.loginUrl}?next=${encodeURIComponent(this.next())}`);
    this.loaded.set(true);
  }
}
