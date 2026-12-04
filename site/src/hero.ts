// The hero: a cipher wall of real, freshly encrypted sessions, a simulated Q-Day, and the fix
// (src/hero/wall.ts). The crypto and the scene load as a separate chunk.
import { run, W } from './hero/fx';

export function initHero(reduced: boolean) {
  const host = document.querySelector<HTMLElement>('#qm');
  const cv = document.querySelector<HTMLCanvasElement>('#qm-cv');
  if (!host || !cv) return;
  const fit = () => {
    const avail = host.parentElement?.clientWidth ?? W;
    host.style.setProperty('--ms', String(innerWidth >= 960 ? 1 : Math.min(1, avail / W)));
  };
  fit();
  addEventListener('resize', fit, { passive: true });
  run(cv, () => import('./hero/wall').then((m) => m.wall), reduced);
}
