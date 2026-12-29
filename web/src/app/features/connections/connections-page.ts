import { DatePipe } from '@angular/common';
import { ChangeDetectionStrategy, Component, OnInit, inject, input, signal } from '@angular/core';
import { MatButtonModule } from '@angular/material/button';
import { RouterLink } from '@angular/router';
import { firstValueFrom } from 'rxjs';
import {
  Connection,
  CredentialsService,
  OauthService,
  Server,
  ServersService,
} from '../../api/generated';
import { errorMessage } from '../../core/api-error';
import { BrowserNavigation } from '../../core/browser-navigation';
import { NotificationService } from '../../core/notification.service';
import { credentialLabel } from '../../core/tool-class';
import { LoadError } from '../../shared/load-error';
import { Loading } from '../../shared/loading';
import { StateKind } from '../../shared/state-icon';
import { StateLine } from '../../shared/state-line';

interface Outcome {
  kind: StateKind;
  text: string;
}

/** How the OAuth round trip ended, from the `oauth` query parameter the callback sets. */
export function oauthOutcome(result: string | undefined): Outcome | null {
  switch (result) {
    case 'connected':
      return {
        kind: 'success',
        text: $localize`:@@connections.oauthConnected:The account is connected.`,
      };
    case 'denied':
      return {
        kind: 'error',
        text: $localize`:@@connections.oauthDenied:The authorization server refused the request. Nothing was stored.`,
      };
    case 'failed':
      return {
        kind: 'error',
        text: $localize`:@@connections.oauthFailed:The connection could not be completed. Try again, and tell an administrator if it repeats.`,
      };
    default:
      return null;
  }
}

@Component({
  selector: 'app-connections-page',
  imports: [DatePipe, MatButtonModule, RouterLink, Loading, LoadError, StateLine],
  templateUrl: './connections-page.html',
  // Same rhythm as the test-mode line in the shell, so stacked state lines sit evenly above the lead.
  styles: `
    .outcome {
      margin: 0 0 16px;
    }
  `,
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class ConnectionsPage implements OnInit {
  private readonly serversApi = inject(ServersService);
  private readonly credentials = inject(CredentialsService);
  private readonly oauth = inject(OauthService);
  private readonly navigation = inject(BrowserNavigation);
  private readonly notifications = inject(NotificationService);

  /** Route parameter of /connections/:id, where the OAuth callback returns and the server page links. */
  readonly id = input<string>();
  /** Query parameter of the OAuth callback: connected, denied or failed. */
  readonly oauthResult = input<string | undefined>(undefined, { alias: 'oauth' });

  protected readonly servers = signal<Server[]>([]);
  protected readonly updated = signal<Record<string, string>>({});
  protected readonly tokens = signal<Record<string, string>>({});
  /** The server whose token form is open; one at a time. */
  protected readonly editing = signal('');
  protected readonly busy = signal('');
  protected readonly loading = signal(true);
  protected readonly loadError = signal('');
  protected readonly formError = signal('');
  protected readonly outcome = signal<Outcome | null>(null);
  protected readonly credentialLabel = credentialLabel;

  async ngOnInit(): Promise<void> {
    this.outcome.set(oauthOutcome(this.oauthResult()));
    await this.load();
    const focus = this.servers().find((s) => s.id === this.id());
    if (focus?.credentialKind === 'pat' && !focus.connected) {
      this.editing.set(focus.id);
    }
  }

  protected async load(): Promise<void> {
    this.loading.set(true);
    this.loadError.set('');
    await this.reload();
    this.loading.set(false);
  }

  private async reload(): Promise<void> {
    try {
      const [servers, connections] = await Promise.all([
        firstValueFrom(this.serversApi.listServers()),
        firstValueFrom(this.credentials.listConnections()),
      ]);
      this.servers.set(servers.items.filter((s) => s.credentialKind !== 'none'));
      this.updated.set(
        Object.fromEntries(connections.items.map((c: Connection) => [c.serverId, c.updatedAt])),
      );
    } catch (e) {
      this.loadError.set(errorMessage(e));
    }
  }

  protected openForm(server: Server): void {
    this.formError.set('');
    this.editing.set(this.editing() === server.id ? '' : server.id);
  }

  protected setToken(serverId: string, value: string): void {
    this.tokens.update((t) => ({ ...t, [serverId]: value }));
  }

  async savePat(server: Server): Promise<void> {
    const token = (this.tokens()[server.id] ?? '').trim();
    if (!token) {
      this.formError.set($localize`:@@connections.pasteFirst:Paste the token first.`);
      return;
    }
    const name = server.displayName;
    await this.run(server.id, async () => {
      await firstValueFrom(this.credentials.putCredential(server.id, { token }));
      this.setToken(server.id, '');
      this.editing.set('');
      this.notifications.success(
        $localize`:@@connections.patSaved:The token for ${name}:name: is stored in the vault.`,
      );
    });
  }

  async connect(server: Server): Promise<void> {
    await this.run(server.id, async () => {
      const { authorizationUrl } = await firstValueFrom(this.oauth.authorizeOAuth(server.id));
      this.navigation.assign(authorizationUrl);
    });
  }

  async disconnect(server: Server): Promise<void> {
    const name = server.displayName;
    await this.run(server.id, async () => {
      await firstValueFrom(this.credentials.deleteCredential(server.id));
      this.notifications.success(
        $localize`:@@connections.disconnected:${name}:name: is disconnected.`,
      );
    });
  }

  private async run(serverId: string, action: () => Promise<void>): Promise<void> {
    if (this.busy()) {
      return;
    }
    this.busy.set(serverId);
    this.formError.set('');
    this.outcome.set(null);
    try {
      await action();
      await this.reload();
    } catch (e) {
      this.notifications.error(errorMessage(e));
    } finally {
      this.busy.set('');
    }
  }
}
