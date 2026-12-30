import {
  ChangeDetectionStrategy,
  Component,
  OnInit,
  computed,
  inject,
  input,
  signal,
} from '@angular/core';
import { FormsModule } from '@angular/forms';
import { MatButtonModule } from '@angular/material/button';
import { Router, RouterLink } from '@angular/router';
import { firstValueFrom } from 'rxjs';
import { OauthService, ServersService } from '../../api/generated';
import { errorMessage } from '../../core/api-error';
import { SessionStore } from '../../core/session.service';
import { NotificationService } from '../../core/notification.service';
import { LoadError } from '../../shared/load-error';
import { Loading } from '../../shared/loading';
import { StateLine } from '../../shared/state-line';
import {
  ServerForm,
  emptyForm,
  formFromServer,
  toCreate,
  toUpdate,
  validate,
} from './server-model';

@Component({
  selector: 'app-server-form-page',
  imports: [FormsModule, MatButtonModule, RouterLink, Loading, LoadError, StateLine],
  templateUrl: './server-form-page.html',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class ServerFormPage implements OnInit {
  private readonly servers = inject(ServersService);
  private readonly oauth = inject(OauthService);
  private readonly router = inject(Router);
  private readonly store = inject(SessionStore);
  private readonly notifications = inject(NotificationService);

  /** Bound from the route; absent on /servers/new. */
  readonly id = input<string>();

  protected readonly editing = computed(() => !!this.id());
  protected readonly form = signal<ServerForm>(emptyForm());
  protected readonly loading = signal(false);
  protected readonly loadError = signal('');
  protected readonly error = signal('');
  protected readonly note = signal('');
  protected readonly saving = signal(false);
  protected readonly discovering = signal(false);
  protected readonly redirectUri = signal('');

  async ngOnInit(): Promise<void> {
    await this.load();
  }

  protected async load(): Promise<void> {
    const id = this.id();
    if (!id) {
      return;
    }
    this.loading.set(true);
    this.loadError.set('');
    try {
      const server = await firstValueFrom(this.servers.getServer(id));
      this.form.set(formFromServer(server));
      this.redirectUri.set(server.oauth?.redirectUri ?? '');
    } catch (e) {
      this.loadError.set(errorMessage(e));
    } finally {
      this.loading.set(false);
    }
  }

  async discover(): Promise<void> {
    const f = this.form();
    if (this.discovering() || f.url.trim() === '') {
      return;
    }
    this.error.set('');
    this.note.set('');
    this.discovering.set(true);
    try {
      const found = await firstValueFrom(this.oauth.discoverOAuth({ url: f.url.trim() }));
      f.oauth.authorizationUrl = found.authorizationUrl;
      f.oauth.tokenUrl = found.tokenUrl;
      if (f.oauth.scope.trim() === '') {
        f.oauth.scope = found.scopes.join(' ');
      }
      if (f.oauth.resource.trim() === '') {
        f.oauth.resource = found.resource;
      }
      // An issuer the administrator typed is the one iss is checked against;
      // discovery must not replace it, and its announcement only counts for
      // the issuer it was made for.
      if (f.oauth.issuer.trim() === '') {
        f.oauth.issuer = found.issuer;
      }
      if (f.oauth.issuer.trim() === found.issuer) {
        f.oauth.issParameterSupported = found.issParameterSupported;
      }
      // The fields were filled in place; a new object makes the OnPush template read them again.
      this.form.set({ ...f });
      const issuer = found.issuer;
      const registration = found.registrationUrl;
      this.note.set(
        registration
          ? $localize`:@@form.discoveredRegistration:Endpoints found at ${issuer}:issuer:. The hub does not register clients itself; the authorization server also offers registration at ${registration}:registration:.`
          : $localize`:@@form.discovered:Endpoints found at ${issuer}:issuer:.`,
      );
    } catch (e) {
      this.error.set(errorMessage(e));
    } finally {
      this.discovering.set(false);
    }
  }

  async save(): Promise<void> {
    if (this.saving()) {
      return;
    }
    const f = this.form();
    const problem = validate(
      f,
      !this.editing(),
      this.store.session()?.allowPlainHttpUpstream === true,
    );
    if (problem) {
      this.error.set(problem);
      return;
    }
    this.error.set('');
    this.saving.set(true);
    try {
      const saved = this.editing()
        ? await firstValueFrom(this.servers.updateServer(f.id, toUpdate(f)))
        : await firstValueFrom(this.servers.createServer(toCreate(f)));
      const name = saved.displayName;
      this.notifications.success($localize`:@@form.saved:${name}:name: is saved.`);
      await this.router.navigate(['/servers', saved.id]);
    } catch (e) {
      this.error.set(errorMessage(e));
    } finally {
      this.saving.set(false);
    }
  }
}
