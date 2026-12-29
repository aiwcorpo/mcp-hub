import { Clipboard } from '@angular/cdk/clipboard';
import { ChangeDetectionStrategy, Component, inject, input } from '@angular/core';
import { MatButtonModule } from '@angular/material/button';
import { NotificationService } from '../core/notification.service';

/** Copies a value and says so in a notification; `what` names the value for both the button and the message. */
@Component({
  selector: 'app-copy-button',
  imports: [MatButtonModule],
  template: `<button mat-stroked-button type="button" (click)="copy()">
    <ng-container i18n="@@copy.button">Copy</ng-container
    ><span class="visually-hidden"> ({{ what() }})</span>
  </button>`,
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class CopyButton {
  private readonly clipboard = inject(Clipboard);
  private readonly notifications = inject(NotificationService);

  readonly text = input.required<string>();
  readonly what = input.required<string>();

  protected copy(): void {
    const what = this.what();
    if (this.clipboard.copy(this.text())) {
      this.notifications.success($localize`:@@copy.done:Copied: ${what}:what:.`);
    } else {
      this.notifications.error(
        $localize`:@@copy.failed:Could not copy ${what}:what:. Select the text and copy it by hand.`,
      );
    }
  }
}
