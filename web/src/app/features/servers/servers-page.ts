import { ChangeDetectionStrategy, Component, OnInit, inject, signal } from '@angular/core';
import { MatButtonModule } from '@angular/material/button';
import { RouterLink } from '@angular/router';
import { firstValueFrom } from 'rxjs';
import { Server, ServersService } from '../../api/generated';
import { errorMessage } from '../../core/api-error';
import { SessionStore } from '../../core/session.service';
import { credentialLabel, roleLabel } from '../../core/tool-class';
import { LoadError } from '../../shared/load-error';
import { Loading } from '../../shared/loading';

@Component({
  selector: 'app-servers-page',
  imports: [MatButtonModule, RouterLink, Loading, LoadError],
  templateUrl: './servers-page.html',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class ServersPage implements OnInit {
  private readonly api = inject(ServersService);
  protected readonly store = inject(SessionStore);

  protected readonly servers = signal<Server[]>([]);
  protected readonly loading = signal(true);
  protected readonly error = signal('');
  protected readonly roleLabel = roleLabel;
  protected readonly credentialLabel = credentialLabel;

  async ngOnInit(): Promise<void> {
    await this.load();
  }

  protected async load(): Promise<void> {
    this.loading.set(true);
    this.error.set('');
    try {
      this.servers.set((await firstValueFrom(this.api.listServers())).items);
    } catch (e) {
      this.error.set(errorMessage(e));
    } finally {
      this.loading.set(false);
    }
  }

  /**
   * The address split before each '/' after the scheme. The template puts a <wbr> between the parts, so a narrow
   * column breaks the URL at a path boundary rather than inside a word.
   */
  protected urlSegments(url: string): string[] {
    const scheme = url.indexOf('://');
    const start = scheme < 0 ? 0 : scheme + 3;
    const rest = url.slice(start).split(/(?=\/)/);
    rest[0] = url.slice(0, start) + rest[0];
    return rest;
  }

  protected isPlainHttp(server: Server): boolean {
    return server.url.startsWith('http://');
  }
}
