import {
  ChangeDetectionStrategy,
  Component,
  OnInit,
  computed,
  inject,
  signal,
} from '@angular/core';
import { MatTabsModule } from '@angular/material/tabs';
import { RouterLink } from '@angular/router';
import { firstValueFrom } from 'rxjs';
import { Server, ServersService } from '../../api/generated';
import { errorMessage } from '../../core/api-error';
import { SessionStore } from '../../core/session.service';
import { CopyButton } from '../../shared/copy-button';
import { StateLine } from '../../shared/state-line';
import { clientSnippets, endpointUrl } from './client-config';

@Component({
  selector: 'app-setup-page',
  imports: [MatTabsModule, RouterLink, CopyButton, StateLine],
  templateUrl: './setup-page.html',
  styleUrl: './setup-page.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class SetupPage implements OnInit {
  private readonly api = inject(ServersService);
  private readonly session = inject(SessionStore);

  protected readonly servers = signal<Server[]>([]);
  /** Empty means the aggregated endpoint. */
  protected readonly selected = signal('');
  protected readonly active = signal(0);
  protected readonly error = signal('');

  protected readonly origin = window.location.origin;
  protected readonly url = computed(() => endpointUrl(this.origin, this.selected() || undefined));
  protected readonly snippets = computed(() =>
    clientSnippets(
      this.selected() ? `hub-${this.selected()}` : 'hub',
      this.url(),
      this.session.session()?.publicClientId ?? '',
    ),
  );
  protected readonly metadataUrl = `${this.origin}/.well-known/oauth-protected-resource`;

  async ngOnInit(): Promise<void> {
    try {
      this.servers.set((await firstValueFrom(this.api.listServers())).items);
    } catch (e) {
      this.error.set(errorMessage(e));
    }
  }

  protected select(value: string): void {
    this.selected.set(value);
  }
}
