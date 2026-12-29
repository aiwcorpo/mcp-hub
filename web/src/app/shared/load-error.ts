import { ChangeDetectionStrategy, Component, input, output } from '@angular/core';
import { MatButtonModule } from '@angular/material/button';

/** Panel that replaces a list or page that could not be loaded. */
@Component({
  selector: 'app-load-error',
  imports: [MatButtonModule],
  template: `
    <section class="panel" role="alert">
      <h2 i18n="@@loadError.title">Could not load the data.</h2>
      <p class="muted">{{ message() }}</p>
      <button mat-stroked-button type="button" (click)="retry.emit()" i18n="@@loadError.retry">
        Refresh
      </button>
    </section>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class LoadError {
  readonly message = input.required<string>();
  readonly retry = output();
}
