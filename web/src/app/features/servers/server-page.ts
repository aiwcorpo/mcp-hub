import {
  ChangeDetectionStrategy,
  Component,
  OnInit,
  computed,
  inject,
  input,
  signal,
} from '@angular/core';
import { MatButtonModule } from '@angular/material/button';
import { MatDialog } from '@angular/material/dialog';
import { Router, RouterLink } from '@angular/router';
import { Observable, firstValueFrom } from 'rxjs';
import {
  Server,
  ServersService,
  TestResult,
  Tool,
  ToolClass,
  ToolsService,
} from '../../api/generated';
import { errorMessage } from '../../core/api-error';
import { SessionStore } from '../../core/session.service';
import { NotificationService } from '../../core/notification.service';
import {
  TOOL_CLASSES,
  classHint,
  classLabel,
  credentialLabel,
  roleLabel,
} from '../../core/tool-class';
import { ConfirmDialog, ConfirmDialogData } from '../../shared/confirm-dialog';
import { CopyButton } from '../../shared/copy-button';
import { LoadError } from '../../shared/load-error';
import { Loading } from '../../shared/loading';
import { StateLine } from '../../shared/state-line';

function stepLabel(name: string): string {
  switch (name) {
    case 'dns':
      return 'DNS';
    case 'tls':
      return 'TLS';
    case 'intermediary_token':
      return $localize`:@@test.stepIntermediary:Intermediary token`;
    case 'tools_list':
      return 'tools/list';
    default:
      return name;
  }
}

function stepStatus(status: string): string {
  switch (status) {
    case 'ok':
      return $localize`:@@test.statusOk:Passed`;
    case 'failed':
      return $localize`:@@test.statusFailed:Failed`;
    default:
      return $localize`:@@test.statusSkipped:Skipped`;
  }
}

@Component({
  selector: 'app-server-page',
  imports: [MatButtonModule, RouterLink, CopyButton, Loading, LoadError, StateLine],
  templateUrl: './server-page.html',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class ServerPage implements OnInit {
  private readonly servers = inject(ServersService);
  private readonly toolsApi = inject(ToolsService);
  private readonly router = inject(Router);
  private readonly dialog = inject(MatDialog);
  private readonly notifications = inject(NotificationService);
  protected readonly store = inject(SessionStore);

  readonly id = input.required<string>();

  protected readonly server = signal<Server | null>(null);
  protected readonly tools = signal<Tool[]>([]);
  protected readonly loading = signal(true);
  protected readonly error = signal('');
  protected readonly toolError = signal('');
  protected readonly testing = signal(false);
  protected readonly result = signal<TestResult | null>(null);
  protected readonly testError = signal('');
  protected readonly busyTool = signal('');
  protected readonly deleting = signal(false);

  protected readonly classes = TOOL_CLASSES;
  protected readonly classHint = classHint;
  protected readonly classLabel = classLabel;
  protected readonly roleLabel = roleLabel;
  protected readonly credentialLabel = credentialLabel;
  protected readonly stepLabel = stepLabel;
  protected readonly stepStatus = stepStatus;
  protected readonly pendingCount = computed(() => this.tools().filter((t) => t.pending).length);
  protected readonly groupRows = computed(() => {
    const groups = this.server()?.groups;
    return groups
      ? [
          { role: classLabel('read'), name: groups.read },
          { role: classLabel('write'), name: groups.write },
          { role: classLabel('destructive'), name: groups.destructive },
        ]
      : [];
  });

  async ngOnInit(): Promise<void> {
    await this.load();
  }

  protected async load(): Promise<void> {
    this.loading.set(true);
    this.error.set('');
    try {
      this.server.set(await firstValueFrom(this.servers.getServer(this.id())));
    } catch (e) {
      this.error.set(errorMessage(e));
      return;
    } finally {
      this.loading.set(false);
    }
    if (this.store.isAdmin()) {
      await this.loadTools();
    }
  }

  private async loadTools(): Promise<void> {
    try {
      this.tools.set((await firstValueFrom(this.toolsApi.listTools(this.id()))).items);
    } catch (e) {
      this.toolError.set(errorMessage(e));
    }
  }

  async runTest(): Promise<void> {
    if (this.testing()) {
      return;
    }
    this.testing.set(true);
    this.testError.set('');
    this.result.set(null);
    try {
      this.result.set(await firstValueFrom(this.servers.testServer(this.id())));
      await this.loadTools();
    } catch (e) {
      this.testError.set(errorMessage(e));
    } finally {
      this.testing.set(false);
    }
  }

  async setClass(tool: Tool, select: HTMLSelectElement): Promise<void> {
    const value = select.value;
    const ok = await this.changeTool(tool.name, () =>
      this.toolsApi.setToolClass(this.id(), tool.name, { class: value as ToolClass }),
    );
    if (!ok) {
      select.value = tool.class;
    }
  }

  async keepClass(tool: Tool): Promise<void> {
    await this.changeTool(tool.name, () =>
      this.toolsApi.setToolClass(this.id(), tool.name, { class: tool.class }),
    );
  }

  async useProposal(tool: Tool): Promise<void> {
    await this.changeTool(tool.name, () => this.toolsApi.clearToolClass(this.id(), tool.name));
  }

  private async changeTool(name: string, call: () => Observable<Tool>): Promise<boolean> {
    if (this.busyTool() !== '') {
      return false;
    }
    this.busyTool.set(name);
    this.toolError.set('');
    try {
      const updated = await firstValueFrom(call());
      this.tools.update((list) => list.map((t) => (t.name === name ? updated : t)));
      return true;
    } catch (e) {
      this.toolError.set(errorMessage(e));
      await this.loadTools();
      return false;
    } finally {
      this.busyTool.set('');
    }
  }

  async remove(server: Server): Promise<void> {
    if (this.deleting()) {
      return;
    }
    const name = server.displayName;
    const data: ConfirmDialogData = {
      title: $localize`:@@server.deleteTitle:Delete ${name}:name:?`,
      message: $localize`:@@server.deleteText:Deleting removes the server, its tool classes and every credential users stored for it. The groups in the identity provider stay.`,
      confirmLabel: $localize`:@@server.deleteConfirm:Delete`,
      destructive: true,
    };
    const confirmed = await firstValueFrom(
      this.dialog
        .open<ConfirmDialog, ConfirmDialogData, boolean>(ConfirmDialog, {
          data,
          // Focus on the dialog itself: on Cancel, the focus state made it look like a filled button.
          autoFocus: 'dialog',
        })
        .afterClosed(),
    );
    if (!confirmed) {
      return;
    }
    this.deleting.set(true);
    try {
      await firstValueFrom(this.servers.deleteServer(this.id()));
      this.notifications.success($localize`:@@server.deleted:${name}:name: is deleted.`);
      await this.router.navigateByUrl('/servers');
    } catch (e) {
      this.notifications.error(errorMessage(e));
    } finally {
      this.deleting.set(false);
    }
  }

  protected annotations(tool: Tool): string {
    const entries = Object.entries(tool.annotations ?? {}).filter(
      ([, v]) => typeof v === 'boolean',
    );
    return entries.map(([k, v]) => `${k}: ${v}`).join(', ');
  }
}
