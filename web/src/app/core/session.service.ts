import { Injectable, computed, inject, signal } from '@angular/core';
import { firstValueFrom } from 'rxjs';
import { Session, SessionService as SessionApi } from '../api/generated';

@Injectable({ providedIn: 'root' })
export class SessionStore {
  private readonly api = inject(SessionApi);
  private readonly state = signal<Session | null>(null);

  readonly session = this.state.asReadonly();
  readonly user = computed(() => this.state()?.user ?? null);
  readonly isAdmin = computed(() => this.state()?.user?.admin === true);
  readonly csrfToken = computed(() => this.state()?.csrfToken ?? '');

  /** Loads the session once; later calls reuse it unless refresh is set. */
  async load(refresh = false): Promise<Session> {
    const known = this.state();
    if (known && !refresh) {
      return known;
    }
    const fresh = await firstValueFrom(this.api.getSession());
    this.state.set(fresh);
    return fresh;
  }
}
