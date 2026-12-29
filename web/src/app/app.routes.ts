import { Routes } from '@angular/router';
import { adminGuard, sessionLoadedGuard, signedInGuard } from './core/guards';

/**
 * No route starts with /api, /mcp, /auth, /oauth or /.well-known: the hub serves those itself.
 * /connections/:id is where the OAuth callback of a system sends the browser back.
 */
export const routes: Routes = [
  { path: '', pathMatch: 'full', redirectTo: 'servers' },
  {
    path: 'login',
    title: $localize`:@@route.login:Sign in`,
    loadComponent: () => import('./features/login/login-page').then((m) => m.LoginPage),
  },
  {
    path: '',
    canActivate: [signedInGuard],
    children: [
      {
        path: 'servers',
        title: $localize`:@@route.servers:MCP servers`,
        loadComponent: () => import('./features/servers/servers-page').then((m) => m.ServersPage),
      },
      {
        path: 'servers/new',
        canActivate: [adminGuard],
        title: $localize`:@@route.addServer:Add server`,
        loadComponent: () =>
          import('./features/servers/server-form-page').then((m) => m.ServerFormPage),
      },
      {
        path: 'servers/:id',
        title: $localize`:@@route.server:Server`,
        loadComponent: () => import('./features/servers/server-page').then((m) => m.ServerPage),
      },
      {
        path: 'servers/:id/edit',
        canActivate: [adminGuard],
        title: $localize`:@@route.editServer:Edit server`,
        loadComponent: () =>
          import('./features/servers/server-form-page').then((m) => m.ServerFormPage),
      },
      {
        path: 'connections',
        title: $localize`:@@route.connections:My connections`,
        loadComponent: () =>
          import('./features/connections/connections-page').then((m) => m.ConnectionsPage),
      },
      {
        path: 'connections/:id',
        title: $localize`:@@route.connections:My connections`,
        loadComponent: () =>
          import('./features/connections/connections-page').then((m) => m.ConnectionsPage),
      },
      {
        path: 'setup',
        title: $localize`:@@route.setup:Endpoint and clients`,
        loadComponent: () => import('./features/setup/setup-page').then((m) => m.SetupPage),
      },
      {
        path: 'calls',
        canActivate: [adminGuard],
        title: $localize`:@@route.calls:Call log`,
        loadComponent: () => import('./features/calls/calls-page').then((m) => m.CallsPage),
      },
    ],
  },
  {
    path: '**',
    canActivate: [sessionLoadedGuard],
    title: $localize`:@@route.notFound:Not found`,
    loadComponent: () => import('./features/login/not-found-page').then((m) => m.NotFoundPage),
  },
];
