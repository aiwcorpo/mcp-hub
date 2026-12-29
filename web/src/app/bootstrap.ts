import { bootstrapApplication } from '@angular/platform-browser';
import { App } from './app';
import { appConfig } from './app.config';

/** Loaded by main.ts after the translations are registered, because the modules below evaluate $localize. */
export async function bootstrap(): Promise<void> {
  await bootstrapApplication(App, appConfig);
}
