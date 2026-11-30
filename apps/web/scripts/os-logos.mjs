import { writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';

const loaderFile = new URL('../src/app/shared/os-logos.loader.ts', import.meta.url);

function isSimpleIconsInstalled() {
  try {
    createRequire(import.meta.url).resolve('simple-icons');
    return true;
  } catch {
    return false;
  }
}

const available = isSimpleIconsInstalled();

const body = available
  ? `export const OS_LOGOS_AVAILABLE = true;
export const loadOsLogos = () => import('./os-logos').then((module) => module.OS_LOGOS);
`
  : `import type { OsLogo } from './os-logo';

export const OS_LOGOS_AVAILABLE = false;
export const loadOsLogos = (): Promise<Record<string, OsLogo>> => Promise.resolve({});
`;

writeFileSync(loaderFile, body);
console.log(`OS logos: ${available ? 'simple-icons found' : 'simple-icons not installed, disabled'}`);
