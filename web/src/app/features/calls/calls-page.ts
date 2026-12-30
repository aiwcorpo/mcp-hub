import { DatePipe } from '@angular/common';
import {
  ChangeDetectionStrategy,
  Component,
  DestroyRef,
  OnInit,
  inject,
  signal,
} from '@angular/core';
import { MatButtonModule } from '@angular/material/button';
import { firstValueFrom } from 'rxjs';
import { AdminEntry, CallEntry, LogsService, Server, ServersService } from '../../api/generated';
import { errorMessage } from '../../core/api-error';
import { classLabel } from '../../core/tool-class';
import { Loading } from '../../shared/loading';
import { StateLine } from '../../shared/state-line';

type Tab = 'calls' | 'admin';

interface DetailPair {
  key: string;
  value: string;
}

/** Long enough that typing a subject does not send a request per key. */
const SEARCH_DELAY_MS = 300;

/**
 * One pair per leaf, nested objects as dotted keys (intermediary.tokenUrl), so a change reads as a list instead of
 * one line of JSON that breaks inside words.
 */
export function detailPairs(detail: Record<string, unknown>, prefix = ''): DetailPair[] {
  return Object.entries(detail).flatMap(([key, value]) => {
    const name = prefix + key;
    if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
      return detailPairs(value as Record<string, unknown>, name + '.');
    }
    return [
      {
        key: name,
        value: typeof value === 'string' && value !== '' ? value : JSON.stringify(value),
      },
    ];
  });
}

@Component({
  selector: 'app-calls-page',
  imports: [DatePipe, MatButtonModule, Loading, StateLine],
  templateUrl: './calls-page.html',
  styleUrl: './calls-page.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class CallsPage implements OnInit {
  private readonly logs = inject(LogsService);
  private readonly serversApi = inject(ServersService);

  protected readonly tab = signal<Tab>('calls');
  protected readonly classLabel = classLabel;
  protected readonly started = signal(false);
  protected readonly servers = signal<Server[]>([]);
  protected readonly calls = signal<CallEntry[]>([]);
  protected readonly changes = signal<AdminEntry[]>([]);
  protected readonly nextCalls = signal(0);
  protected readonly nextChanges = signal(0);
  protected readonly loading = signal(false);
  protected readonly error = signal('');
  protected readonly filterServer = signal('');
  protected readonly filterUser = signal('');
  protected readonly expanded = signal<ReadonlySet<number>>(new Set());
  protected readonly showLabel = $localize`:@@calls.showDetails:Show details`;
  protected readonly hideLabel = $localize`:@@calls.hideDetails:Hide details`;
  private changesLoaded = false;
  private searchTimer: ReturnType<typeof setTimeout> | undefined;
  // Filters apply as the user types, so an older response can arrive after a newer one and must be dropped.
  private callsRequest = 0;

  constructor() {
    inject(DestroyRef).onDestroy(() => clearTimeout(this.searchTimer));
  }

  async ngOnInit(): Promise<void> {
    try {
      this.servers.set((await firstValueFrom(this.serversApi.listServers())).items);
    } catch (e) {
      this.error.set(errorMessage(e));
    }
    await this.loadCalls(true);
    this.started.set(true);
  }

  protected async show(tab: Tab): Promise<void> {
    this.tab.set(tab);
    if (tab === 'admin' && !this.changesLoaded) {
      this.changesLoaded = true;
      await this.loadChanges(true);
    }
  }

  protected async onServer(event: Event): Promise<void> {
    this.filterServer.set((event.target as HTMLSelectElement).value);
    clearTimeout(this.searchTimer);
    await this.loadCalls(true);
  }

  protected onUser(event: Event): void {
    this.filterUser.set((event.target as HTMLInputElement).value);
    clearTimeout(this.searchTimer);
    this.searchTimer = setTimeout(() => void this.loadCalls(true), SEARCH_DELAY_MS);
  }

  protected toggle(id: number): void {
    this.expanded.update((open) => {
      const next = new Set(open);
      if (!next.delete(id)) {
        next.add(id);
      }
      return next;
    });
  }

  protected async loadCalls(fresh: boolean): Promise<void> {
    if (!fresh && this.loading()) {
      return;
    }
    const ticket = ++this.callsRequest;
    this.loading.set(true);
    this.error.set('');
    try {
      const page = await firstValueFrom(
        this.logs.listCallLog(
          this.filterServer() || undefined,
          this.filterUser().trim() || undefined,
          fresh ? undefined : this.nextCalls(),
          50,
        ),
      );
      if (ticket !== this.callsRequest) {
        return;
      }
      this.calls.update((list) => (fresh ? page.items : [...list, ...page.items]));
      this.nextCalls.set(page.next);
    } catch (e) {
      if (ticket === this.callsRequest) {
        this.error.set(errorMessage(e));
      }
    } finally {
      if (ticket === this.callsRequest) {
        this.loading.set(false);
      }
    }
  }

  protected async loadChanges(fresh: boolean): Promise<void> {
    if (!fresh && this.loading()) {
      return;
    }
    this.loading.set(true);
    this.error.set('');
    try {
      const page = await firstValueFrom(
        this.logs.listAdminLog(fresh ? undefined : this.nextChanges(), 50),
      );
      this.changes.update((list) => (fresh ? page.items : [...list, ...page.items]));
      this.nextChanges.set(page.next);
    } catch (e) {
      this.error.set(errorMessage(e));
    } finally {
      this.loading.set(false);
    }
  }

  protected statusLabel(status: string): string {
    switch (status) {
      case 'ok':
        return $localize`:@@calls.statusOk:Done`;
      case 'not_connected':
        return $localize`:@@calls.statusNotConnected:Account not connected`;
      case 'refresh_failed':
        return $localize`:@@calls.statusRefresh:Token refresh failed`;
      case 'intermediary_unavailable':
        return $localize`:@@calls.statusIntermediary:Intermediary unavailable`;
      case 'denied':
        return $localize`:@@calls.statusDenied:Refused (no role)`;
      case 'refused':
        return $localize`:@@calls.statusRefused:Credentials refused by the server`;
      case 'unavailable':
        return $localize`:@@calls.statusUnavailable:Server unavailable`;
      case 'aborted':
        return $localize`:@@calls.statusAborted:Connection closed before the answer`;
      case 'error':
        return $localize`:@@calls.statusError:Error from the server`;
      default:
        return status;
    }
  }

  protected detail(entry: AdminEntry): DetailPair[] | null {
    const pairs = detailPairs(entry.detail ?? {});
    return pairs.length ? pairs : null;
  }
}
