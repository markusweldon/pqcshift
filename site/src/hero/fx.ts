// Drawing helpers for the hero: colours, text that hashes in, and a runner that loops a timeline
// while the hero is on screen, with fresh keys for every loop.

export type RGB = [number, number, number];
export const FG: RGB = [226, 232, 240];
export const DIM: RGB = [120, 130, 150];
export const LIME: RGB = [198, 244, 50];
export const RED: RGB = [255, 123, 114];
export const AMBER: RGB = [255, 190, 92];
export const BLUE: RGB = [125, 178, 255];
export const VIOLET: RGB = [191, 162, 255];
export const WHITE: RGB = [250, 255, 235];
export const MONO = '"JetBrains Mono", ui-monospace, monospace';
export const SANS = '"Space Grotesk", ui-sans-serif, system-ui, sans-serif';
export const W = 420;
export const H = 500;

export const clamp = (v: number) => (v < 0 ? 0 : v > 1 ? 1 : v);
export const ease = (v: number) => (v < 0.5 ? 4 * v * v * v : 1 - Math.pow(-2 * v + 2, 3) / 2);
export const span = (t: number, a: number, b: number) => clamp((t - a) / (b - a));
export const mix = (a: RGB, b: RGB, k: number): RGB => [a[0] + (b[0] - a[0]) * k, a[1] + (b[1] - a[1]) * k, a[2] + (b[2] - a[2]) * k];
export const rgba = (c: RGB, a: number) => `rgba(${c[0] | 0},${c[1] | 0},${c[2] | 0},${a.toFixed(3)})`;
export const hex = (u: Uint8Array) => Array.from(u, (b) => b.toString(16).padStart(2, '0'));

/** A stable pseudo-random number in [0, 1) for a pair of integers. */
export const noise = (a: number, b: number) => {
  const x = Math.sin(a * 12.9898 + b * 78.233) * 43758.5453;
  return x - Math.floor(x);
};
const HEXG = '0123456789abcdef';
const GLY = '0123456789abcdef#%&*+<>/=$@ABCDEFXYZ';
/** A glyph that changes about every 55 ms, the same for the same cell at the same moment. */
export const churn = (seed: number, t: number, set: 'hex' | 'any' = 'hex') => {
  const s = set === 'hex' ? HEXG : GLY;
  return s[Math.floor(noise(seed, Math.floor(t / 55)) * s.length)];
};

export type Ctx = CanvasRenderingContext2D;

export function setup(cv: HTMLCanvasElement) {
  const ctx = cv.getContext('2d')!;
  const dpr = Math.min(2, window.devicePixelRatio || 1);
  cv.width = W * dpr;
  cv.height = H * dpr;
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  return ctx;
}

export function text(ctx: Ctx, s: string, x: number, y: number, size: number, c: RGB, a = 1, o: { w?: number; font?: string; align?: CanvasTextAlign } = {}) {
  ctx.font = `${o.w ?? 500} ${size}px ${o.font ?? MONO}`;
  ctx.textAlign = o.align ?? 'left';
  ctx.fillStyle = rgba(c, a);
  ctx.fillText(s, x, y);
  return ctx.measureText(s).width;
}

/**
 * Text that hashes in: each character churns, then locks left to right, flashing as it lands.
 * `from` is when the first character locks; `per` the ms between characters; `lead` how long
 * characters churn before they lock. Returns the drawn width.
 */
export function decode(ctx: Ctx, s: string, x: number, y: number, size: number, c: RGB, t: number, from: number, o: { per?: number; lead?: number; a?: number; w?: number; seed?: number; cw?: number; set?: 'hex' | 'any' } = {}) {
  const per = o.per ?? 22;
  const lead = o.lead ?? 260;
  const a = o.a ?? 1;
  ctx.font = `${o.w ?? 500} ${size}px ${MONO}`;
  ctx.textAlign = 'left';
  const cw = o.cw ?? size * 0.6;
  for (let i = 0; i < s.length; i++) {
    const lock = from + i * per;
    if (t < lock - lead || s[i] === ' ') continue;
    let ch = s[i];
    let col = c;
    let al = a;
    if (t < lock) {
      ch = churn((o.seed ?? 7) * 131 + i, t, o.set ?? 'any');
      col = mix(c, DIM, 0.45);
      al = a * 0.75;
    } else if (t - lock < 110) col = WHITE;
    ctx.fillStyle = rgba(col, al);
    ctx.fillText(ch, x + i * cw, y);
  }
  return s.length * cw;
}

export function live(ctx: Ctx, x: number, y: number) {
  ctx.fillStyle = rgba(LIME, 0.6 + 0.4 * Math.sin(performance.now() / 300));
  ctx.beginPath();
  ctx.arc(x - 70, y - 4, 3, 0, Math.PI * 2);
  ctx.fill();
  text(ctx, 'live keys', x, y, 10.5, LIME, 0.9, { align: 'right' });
}

export function foot(ctx: Ctx, a: string, b: string) {
  text(ctx, a, 22, H - 30, 9.5, DIM, 1);
  text(ctx, b, 22, H - 16, 9.5, DIM, 1);
}

export type Scene<D> = {
  duration: number;
  /** The moment to show when the visitor prefers reduced motion. */
  still: number;
  prepare: () => Promise<D>;
  draw: (ctx: Ctx, t: number, d: D) => void;
};

/** Plays a scene in a loop while it is on screen, with fresh keys for every loop. */
export function run<D>(cv: HTMLCanvasElement, load: () => Promise<Scene<D>>, reduced: boolean) {
  const ctx = setup(cv);
  const say = (s: string) => {
    ctx.clearRect(0, 0, W, H);
    text(ctx, s, 22, 44, 11, DIM);
  };
  if (!globalThis.crypto?.subtle) {
    say('This needs Web Crypto (a secure page).');
    return;
  }
  say('generating keys in your browser…');
  let scene!: Scene<D>;
  let data: D | null = null;
  let next: Promise<D> | null = null;
  const refresh = () => (next ??= scene.prepare().then((d) => ((next = null), d)));
  let t = 0;
  let visible = false;
  new IntersectionObserver((es) => es.forEach((e) => (visible = e.isIntersecting))).observe(cv);
  const paint = () => {
    ctx.clearRect(0, 0, W, H);
    ctx.globalAlpha = reduced ? 1 : clamp(Math.min(t / 300, (scene.duration - t) / 400));
    scene.draw(ctx, t, data!);
    ctx.globalAlpha = 1;
  };
  Promise.all([load(), document.fonts?.ready])
    .then(([s]) => ((scene = s), refresh()))
    .then((d) => {
      data = d;
      if (reduced) {
        t = scene.still;
        paint();
        return;
      }
      let last = performance.now();
      let pending: Promise<D> | null = refresh();
      const frame = (now: number) => {
        const dt = Math.min(64, now - last);
        last = now;
        if (visible && !document.hidden) {
          t += dt;
          if (t >= scene.duration) {
            t = 0;
            pending?.then((d) => (data = d));
            pending = refresh();
          }
          paint();
        }
        requestAnimationFrame(frame);
      };
      requestAnimationFrame(frame);
    })
    .catch(() => say('Could not generate keys in this browser.'));
}
