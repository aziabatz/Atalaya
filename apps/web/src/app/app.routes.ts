import { Routes } from '@angular/router';

export const routes: Routes = [
  { path: '', pathMatch: 'full', redirectTo: 'dashboard' },
  {
    path: 'dashboard',
    title: 'Dashboard · Atalaya',
    loadComponent: () => import('./features/dashboard/dashboard').then((page) => page.Dashboard),
  },
  {
    path: 'targets',
    title: 'Targets · Atalaya',
    loadComponent: () => import('./features/targets/target-list').then((page) => page.TargetList),
  },
  {
    path: 'targets/:id',
    title: 'Target · Atalaya',
    loadComponent: () => import('./features/targets/target-detail').then((page) => page.TargetDetail),
  },
  {
    path: 'groups',
    title: 'Groups · Atalaya',
    loadComponent: () => import('./features/groups/group-list').then((page) => page.GroupList),
  },
  {
    path: 'findings',
    title: 'Findings · Atalaya',
    loadComponent: () => import('./features/findings/finding-list').then((page) => page.FindingList),
  },
  {
    path: 'sources',
    title: 'Sources · Atalaya',
    loadComponent: () => import('./features/sources/source-list').then((page) => page.SourceList),
  },
  {
    path: 'scans',
    title: 'Scans · Atalaya',
    loadComponent: () => import('./features/scans/scan-list').then((page) => page.ScanList),
  },
  {
    path: 'notifications',
    title: 'Notifications · Atalaya',
    loadComponent: () =>
      import('./features/notifications/notification-list').then((page) => page.NotificationList),
  },
  {
    path: 'settings',
    title: 'Settings · Atalaya',
    loadComponent: () => import('./features/settings/settings').then((page) => page.Settings),
  },
  { path: '**', redirectTo: 'dashboard' },
];
