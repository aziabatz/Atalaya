import { Component, computed, inject, input, signal } from '@angular/core';
import { ClrIcon } from '@clr/angular/icon';
import { OsIconsSetting } from '../core/os-icons-setting';
import { Target } from './models';
import type { OsLogo } from './os-logo';
import { loadOsLogos } from './os-logos.loader';

const RED_LUMINANCE_WEIGHT = 0.2126;
const GREEN_LUMINANCE_WEIGHT = 0.7152;
const BLUE_LUMINANCE_WEIGHT = 0.0722;
const TOO_DARK_FOR_DARK_THEME_LUMINANCE = 0.25;

const logosById = signal<Record<string, OsLogo>>({});
let logosRequested = false;

function loadLogosOnce(): void {
  if (logosRequested) return;
  logosRequested = true;
  loadOsLogos().then(
    (logos) => logosById.set(logos),
    () => undefined,
  );
}

function colorChannel(hex: string, offset: number): number {
  return parseInt(hex.slice(offset, offset + 2), 16) / 255;
}

function relativeLuminance(hex: string): number {
  const red = colorChannel(hex, 0);
  const green = colorChannel(hex, 2);
  const blue = colorChannel(hex, 4);
  return (
    RED_LUMINANCE_WEIGHT * red + GREEN_LUMINANCE_WEIGHT * green + BLUE_LUMINANCE_WEIGHT * blue
  );
}

@Component({
  selector: 'app-os-icon',
  imports: [ClrIcon],
  host: { '[style.display]': 'hostDisplay()' },
  templateUrl: './os-icon.html',
  styleUrl: './os-icon.css',
})
export class OsIcon {
  protected readonly setting = inject(OsIconsSetting);
  readonly os = input.required<Target['os']>();
  readonly brand = input(false);

  protected readonly hostDisplay = computed(() => (this.setting.enabled() ? null : 'none'));

  protected readonly logo = computed(() => {
    const os = this.os();
    if (!os) return null;
    const logos = logosById();
    for (const id of [os.id, ...os.id_like]) {
      if (logos[id]) return logos[id];
    }
    return null;
  });

  protected readonly fallbackLabel = computed(() => this.os()?.pretty_name ?? 'Unknown system');

  constructor() {
    if (this.setting.enabled()) loadLogosOnce();
  }

  protected isTooDarkForDarkTheme(hex: string): boolean {
    return relativeLuminance(hex) < TOO_DARK_FOR_DARK_THEME_LUMINANCE;
  }
}
