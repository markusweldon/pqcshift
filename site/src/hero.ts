// The hero: what a quantum computer does to RSA, and why a lattice holds.
//
// Act 1, Shor vs RSA. This browser generates a real RSA-2048 key. Its public modulus N is shown as
// bytes. Shor's algorithm is simulated (no quantum computer can run it at this size yet): the
// interference, then the quantum Fourier transform's periodic peaks, then N splits into this key's
// real factors p and q (p × q = N is checked here with BigInt) and the private exponent d falls out.
//
// Act 2, the lattice. A real ML-KEM-768 key pair and a real encapsulation. A 2-D lattice stands in
// for the 768-dimensional one: the public basis is long and skewed, the secret basis is short.
// Guessing the hidden point from the public basis's cell lands on wrong lattice points; the secret
// basis finds the right one. The numbers below are worked so that this is exactly what happens.

const $ = <T extends Element = HTMLElement>(sel: string, root: ParentNode = document) => root.querySelector(sel) as T | null;

type Rsa = { n: string[]; p: string[]; q: string[]; d: string; ok: boolean };
type Kem = { pk: string[]; ss: string; match: boolean };

const hexOf = (u: Uint8Array) => Array.from(u, (b) => b.toString(16).padStart(2, '0'));
const b64u = (s: string) => {
  const t = s.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(t + '==='.slice((t.length + 3) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
};
const big = (u: Uint8Array) => BigInt(`0x${hexOf(u).join('') || '0'}`);

async function newRsa(): Promise<Rsa> {
  const k = await crypto.subtle.generateKey(
    { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true,
    ['sign', 'verify'],
  );
  const j = await crypto.subtle.exportKey('jwk', k.privateKey);
  const n = b64u(j.n!);
  const p = b64u(j.p!);
  const q = b64u(j.q!);
  const d = b64u(j.d!);
  return { n: hexOf(n), p: hexOf(p), q: hexOf(q), d: hexOf(d).join(''), ok: big(p) * big(q) === big(n) };
}

async function newKem(): Promise<Kem> {
  const { ml_kem768 } = await import('@noble/post-quantum/ml-kem.js');
  const { publicKey, secretKey } = ml_kem768.keygen();
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(publicKey);
  const back = ml_kem768.decapsulate(cipherText, secretKey);
  return {
    pk: hexOf(publicKey.slice(0, 64)),
    ss: hexOf(sharedSecret).join(''),
    match: back.length === sharedSecret.length && back.every((b, i) => b === sharedSecret[i]),
  };
}

type RGB = [number, number, number];
const FG: RGB = [226, 232, 240];
const DIM: RGB = [120, 130, 150];
const LIME: RGB = [198, 244, 50];
const RED: RGB = [255, 123, 114];
const AMBER: RGB = [255, 190, 92];
const BLUE: RGB = [125, 178, 255];
const VIOLET: RGB = [191, 162, 255];
const WHITE: RGB = [250, 255, 235];

const clamp = (v: number) => (v < 0 ? 0 : v > 1 ? 1 : v);
const ease = (v: number) => (v < 0.5 ? 4 * v * v * v : 1 - Math.pow(-2 * v + 2, 3) / 2);
const mix = (a: RGB, b: RGB, t: number): RGB => [a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, a[2] + (b[2] - a[2]) * t];
const rgba = (c: RGB, a: number) => `rgba(${c[0] | 0},${c[1] | 0},${c[2] | 0},${a.toFixed(3)})`;
const MONO = '"JetBrains Mono", ui-monospace, monospace';
const SANS = '"Space Grotesk", ui-sans-serif, system-ui, sans-serif';

// The lattice (act 2), in lattice units; screen y grows downward.
type V = [number, number];
const add = (a: V, b: V): V => [a[0] + b[0], a[1] + b[1]];
const mul = (k: number, a: V): V => [k * a[0], k * a[1]];
const G1: V = [30, 7]; // the secret, short basis
const G2: V = [9, 28];
const B1: V = add(mul(2, G1), G2); // the public basis: long and skewed, the same lattice (det 777 both)
const B2: V = add(G1, G2);
const L: V = add(mul(4, G1), mul(2, G2)); // the hidden lattice point
const E: V = [8, -2]; // the noise
const T: V = add(L, E); // what the attacker sees
const coords = (t: V, a: V, b: V): V => {
  const det = a[0] * b[1] - a[1] * b[0];
  return [(t[0] * b[1] - t[1] * b[0]) / det, (a[0] * t[1] - a[1] * t[0]) / det];
};
const at = (c: V, a: V, b: V): V => add(mul(c[0], a), mul(c[1], b));
const round = (c: V): V => [Math.round(c[0]), Math.round(c[1])];
const cell = (a: V, b: V): V[] => {
  const c = coords(T, a, b);
  return [[0, 0], [1, 0], [1, 1], [0, 1]].map(([i, j]) => at([Math.floor(c[0]) + i, Math.floor(c[1]) + j], a, b));
};
// Rounding with the public basis lands on L − B2, about 57 units away; with the secret basis, on L.
const BAD = at(round(coords(T, B1, B2)), B1, B2);
const GOOD = at(round(coords(T, G1, G2)), G1, G2);
const PUB_CELL = cell(B1, B2);
const SEC_CELL = cell(G1, G2);

const ACT = 10_000;
const CYCLE = ACT * 2;

export function initHero(reduced: boolean) {
  const host = $('#qm');
  const cv = $<HTMLCanvasElement>('#qm-cv');
  const ctx = cv?.getContext('2d');
  if (!host || !cv || !ctx) return;

  const W = 420;
  const H = 500;
  const dpr = Math.min(2, window.devicePixelRatio || 1);
  cv.width = W * dpr;
  cv.height = H * dpr;
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  const fit = () => {
    const avail = host.parentElement?.clientWidth ?? W;
    host.style.setProperty('--ms', String(innerWidth >= 960 ? 1 : Math.min(1, avail / W)));
  };
  fit();
  addEventListener('resize', fit, { passive: true });

  const say = (s: string) => {
    ctx.clearRect(0, 0, W, H);
    ctx.fillStyle = rgba(DIM, 1);
    ctx.font = `500 12px ${MONO}`;
    ctx.textAlign = 'left';
    ctx.fillText(s, 22, 44);
  };
  if (!globalThis.crypto?.subtle) return say('This needs Web Crypto (a secure page).');

  let rsa: Rsa | null = null;
  let kem: Kem | null = null;
  let nextRsa: Promise<Rsa> | null = null;
  let nextKem: Promise<Kem> | null = null;
  const refreshRsa = () => (nextRsa ??= newRsa().then((r) => ((rsa = r), (nextRsa = null), r)));
  const refreshKem = () => (nextKem ??= newKem().then((k) => ((kem = k), (nextKem = null), k)));

  const text = (s: string, x: number, y: number, size: number, c: RGB, a = 1, o: { w?: number; font?: string; align?: CanvasTextAlign } = {}) => {
    ctx.font = `${o.w ?? 500} ${size}px ${o.font ?? MONO}`;
    ctx.textAlign = o.align ?? 'left';
    ctx.fillStyle = rgba(c, a);
    ctx.fillText(s, x, y);
    return ctx.measureText(s).width;
  };
  const line = (a: V, b: V, c: RGB, al: number, w = 1.5, dash: number[] = []) => {
    ctx.strokeStyle = rgba(c, al);
    ctx.lineWidth = w;
    ctx.setLineDash(dash);
    ctx.beginPath();
    ctx.moveTo(a[0], a[1]);
    ctx.lineTo(b[0], b[1]);
    ctx.stroke();
    ctx.setLineDash([]);
  };
  const arrow = (a: V, b: V, c: RGB, al: number, k: number, w = 2) => {
    const e: V = [a[0] + (b[0] - a[0]) * k, a[1] + (b[1] - a[1]) * k];
    line(a, e, c, al, w);
    if (k < 0.98) return;
    const ang = Math.atan2(b[1] - a[1], b[0] - a[0]);
    ctx.fillStyle = rgba(c, al);
    ctx.beginPath();
    ctx.moveTo(b[0], b[1]);
    ctx.lineTo(b[0] - 9 * Math.cos(ang - 0.4), b[1] - 9 * Math.sin(ang - 0.4));
    ctx.lineTo(b[0] - 9 * Math.cos(ang + 0.4), b[1] - 9 * Math.sin(ang + 0.4));
    ctx.closePath();
    ctx.fill();
  };
  const dot = (p: V, r: number, c: RGB, al: number) => {
    ctx.fillStyle = rgba(c, al);
    ctx.beginPath();
    ctx.arc(p[0], p[1], r, 0, Math.PI * 2);
    ctx.fill();
  };
  const ring = (p: V, r: number, c: RGB, al: number, w = 1.5) => {
    ctx.strokeStyle = rgba(c, al);
    ctx.lineWidth = w;
    ctx.beginPath();
    ctx.arc(p[0], p[1], r, 0, Math.PI * 2);
    ctx.stroke();
  };
  const cross = (p: V, c: RGB, al: number) => {
    line([p[0] - 5, p[1] - 5], [p[0] + 5, p[1] + 5], c, al, 2);
    line([p[0] - 5, p[1] + 5], [p[0] + 5, p[1] - 5], c, al, 2);
  };

  const GX = 22; // byte grid
  const GY = 64;
  const CW = 23.5;
  const RH = 14.5;

  // The two tabs double as buttons: a click jumps to that act.
  const tabs: [number, number][] = [];
  const header = (act: 0 | 1) => {
    const names = ['RSA-2048', 'ML-KEM-768'];
    let x = GX;
    tabs.length = 0;
    names.forEach((s, i) => {
      ctx.font = `600 11px ${MONO}`;
      const w = ctx.measureText(s).width + 20;
      const on = i === act;
      const c = i === 0 ? RED : LIME;
      ctx.fillStyle = on ? rgba(c, 0.14) : 'rgba(0,0,0,0)';
      ctx.strokeStyle = on ? rgba(c, 0.6) : rgba(DIM, 0.35);
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.roundRect(x, 16, w, 22, 11);
      ctx.fill();
      ctx.stroke();
      text(s, x + 10, 31, 11, on ? c : DIM, 1, { w: 600 });
      tabs.push([x, x + w]);
      x += w + 6;
    });
    text('vs Shor', x + 2, 31, 11, DIM, 1);
    dot([W - GX - 68, 27], 3, LIME, 0.6 + 0.4 * Math.sin(performance.now() / 300));
    text('live keys', W - GX, 31, 10.5, LIME, 0.9, { align: 'right' });
  };
  const foot = (a: string, b: string) => {
    text(a, GX, H - 30, 9.5, DIM, 1);
    text(b, GX, H - 16, 9.5, DIM, 1);
  };

  // ---------------------------------------------------------------- act 1: Shor vs RSA
  const SHOR0 = 1300;
  const SHOR1 = 4900;
  const SPLIT = 5000;
  const drawShor = (a: number, k: Rsa) => {
    header(0);
    const labA = clamp((a - SPLIT - 300) / 300);
    text('public modulus N · 2048 bits · made just now', GX, GY - 10, 10, DIM, 1 - labA);
    if (labA > 0) {
      const w = text('p, 1024 bits ↓', GX, GY - 10, 10, RED, labA);
      text('   q, 1024 bits, below the line', GX + w, GY - 10, 10, AMBER, labA);
    }
    const shor = a > SHOR0 && a < SHOR1 ? Math.sin(Math.PI * clamp((a - SHOR0) / (SHOR1 - SHOR0))) : 0;
    ctx.font = `500 10.5px ${MONO}`;
    ctx.textAlign = 'left';
    for (let r = 0; r < 16; r++) {
      const rowIn = clamp((a - r * 50) / 300);
      if (rowIn <= 0) continue;
      const flipAt = SPLIT + r * 70;
      for (let c = 0; c < 16; c++) {
        const i = r * 16 + c;
        let s = k.n[i];
        let col = FG;
        let al = 0.5 * rowIn;
        if (a >= flipAt) {
          s = r < 8 ? k.p[i] : k.q[i - 128];
          col = a - flipAt < 140 ? WHITE : r < 8 ? RED : AMBER;
          al = 0.95;
        } else if (shor > 0) {
          const w = 0.5 + 0.5 * Math.sin(c * 0.72 + a / 190) * Math.cos(r * 0.5 - a / 300);
          col = mix(FG, VIOLET, w * shor);
          al = 0.5 + 0.5 * w * shor;
          if (Math.random() < 0.05 * shor) s = ((Math.random() * 256) | 0).toString(16).padStart(2, '0');
        }
        ctx.fillStyle = rgba(col, al);
        ctx.fillText(s ?? '··', GX + c * CW, GY + 4 + r * RH);
      }
    }
    if (a >= SPLIT + 8 * 70) {
      const k2 = clamp((a - SPLIT - 560) / 400);
      const y = GY + 7 * RH + 7;
      line([GX - 4, y], [GX - 4 + (W - 2 * GX + 8) * k2, y], DIM, 0.7, 1, [3, 3]);
    }
    // Shor, simulated: interference, then the quantum Fourier transform's peaks
    const hy = GY + 16 * RH + 16;
    const histA = clamp((a - SHOR0 + 200) / 400) * (1 - clamp((a - SHOR1 + 300) / 300));
    if (histA > 0) {
      text("Shor's algorithm (simulated) · QFT", GX, hy, 10, VIOLET, histA);
      const kk = ease(clamp((a - SHOR0 - 500) / 2400));
      const n = 56;
      const step = (W - 2 * GX) / n;
      for (let i = 0; i < n; i++) {
        const noise = 0.35 + 0.65 * Math.abs(Math.sin(i * 12.9898 + Math.floor(a / 90) * 0.37));
        const peak = i % 7 === 0 ? 1 : 0.05;
        const h = 56 * ((1 - kk) * noise * 0.55 + kk * peak);
        const on = i % 7 === 0;
        ctx.fillStyle = rgba(on && kk > 0.5 ? VIOLET : mix(VIOLET, DIM, 0.5), histA * (0.45 + 0.55 * (on ? kk : 0)));
        ctx.fillRect(GX + i * step, hy + 72 - h, step - 2.5, h);
      }
      text(kk > 0.92 ? 'peaks repeat every r → period found → gcd → p, q' : 'measuring… amplitudes interfere', GX, hy + 90, 10, VIOLET, histA * 0.95);
    }
    // The result: the real factors, checked here
    const resA = clamp((a - SPLIT - 700) / 400);
    if (resA > 0) {
      const y = hy + 4;
      const w = text('N = p × q', GX, y, 13, FG, resA, { w: 700 });
      if (k.ok) text('  ✓ checked in your browser', GX + w, y, 10.5, LIME, resA);
      const dA = clamp((a - SPLIT - 1300) / 200);
      if (dA > 0) {
        const chars = Math.floor(clamp((a - SPLIT - 1300) / 1300) * 34);
        const w2 = text('private key d = ', GX, y + 22, 10.5, DIM, dA);
        text(`${k.d.slice(0, chars)}${chars >= 34 ? '…' : ''}`, GX + w2, y + 22, 10.5, RED, dA);
      }
      const vA = clamp((a - SPLIT - 2600) / 350);
      if (vA > 0) {
        text('BROKEN', GX, y + 62, 30, RED, vA, { w: 700, font: SANS });
        text('RSA, ECC and Diffie-Hellman all fall', GX + 132, y + 48, 10.5, FG, vA * 0.9);
        text('to Shor on a large quantum computer.', GX + 132, y + 62, 10.5, FG, vA * 0.9);
      }
    }
    foot('Simulated attack: no quantum computer can do this yet.', 'The key, p, q and d are real, generated in your browser.');
  };

  // ---------------------------------------------------------------- act 2: the lattice holds
  const VX = GX;
  const VY = 118;
  const VW = W - 2 * GX;
  const VH = 238;
  const O: V = [VX + 70, VY + 60];
  const S = (p: V): V => [O[0] + p[0], O[1] + p[1]];
  const pts: V[] = [];
  for (let i = -14; i <= 14; i++)
    for (let j = -14; j <= 14; j++) {
      const p = S(at([i, j], G1, G2));
      if (p[0] > VX + 4 && p[0] < VX + VW - 4 && p[1] > VY + 4 && p[1] < VY + VH - 4) pts.push(p);
    }
  const R0 = Math.hypot(VW, VH);
  const tp = S(T);
  const outline = (corners: V[], c: RGB, k: number) => {
    const q = corners.map(S);
    ctx.strokeStyle = rgba(c, 0.8);
    ctx.lineWidth = 1.4;
    ctx.setLineDash([4, 3]);
    ctx.beginPath();
    ctx.moveTo(q[0][0], q[0][1]);
    for (let i = 1; i <= 4; i++) {
      const seg = clamp(k * 4 - (i - 1));
      const p = q[i % 4];
      const prev = q[i - 1];
      ctx.lineTo(prev[0] + (p[0] - prev[0]) * seg, prev[1] + (p[1] - prev[1]) * seg);
      if (seg < 1) break;
    }
    ctx.stroke();
    ctx.setLineDash([]);
  };
  const probe = (to: V, c: RGB, k: number, end: (p: V) => void) => {
    if (k <= 0) return;
    const sp = S(to);
    const q: V = [tp[0] + (sp[0] - tp[0]) * k, tp[1] + (sp[1] - tp[1]) * k];
    line(tp, q, c, 0.8, 1.4, [2, 3]);
    if (k >= 1) end(sp);
    else dot(q, 3, c, 1);
  };
  const drawLattice = (b: number, k: Kem) => {
    header(1);
    text('public key · 1,184 bytes (first 48) · made just now', GX, GY - 10, 10, DIM, 1);
    ctx.font = `500 10.5px ${MONO}`;
    ctx.textAlign = 'left';
    for (let r = 0; r < 3; r++) {
      const rowIn = clamp((b - r * 60) / 300);
      for (let c = 0; c < 16; c++) {
        ctx.fillStyle = rgba(FG, 0.5 * rowIn);
        ctx.fillText(k.pk[r * 16 + c], GX + c * CW, GY + 4 + r * RH);
      }
    }
    ctx.save();
    ctx.beginPath();
    ctx.roundRect(VX, VY, VW, VH, 12);
    ctx.fillStyle = 'rgba(10,14,22,0.7)';
    ctx.fill();
    ctx.strokeStyle = rgba(DIM, 0.3);
    ctx.lineWidth = 1;
    ctx.stroke();
    ctx.clip();
    // More dimensions: rotated copies of the lattice drift in, then out.
    const fog = clamp((b - 4900) / 900) * (1 - clamp((b - 6300) / 700));
    if (fog > 0)
      for (let l = 1; l <= 5; l++) {
        const ang = l * 0.55 + b / 5200;
        const sc = 1 + l * 0.09;
        ctx.fillStyle = rgba(BLUE, 0.22 * fog);
        for (const p of pts) {
          const x = p[0] - tp[0];
          const y = p[1] - tp[1];
          ctx.fillRect(tp[0] + sc * (x * Math.cos(ang) - y * Math.sin(ang)) - 1, tp[1] + sc * (x * Math.sin(ang) + y * Math.cos(ang)) - 1, 2, 2);
        }
      }
    for (const p of pts) {
      const dd = Math.hypot(p[0] - O[0], p[1] - O[1]);
      const inA = clamp((b * 0.3 - dd) / 40);
      if (inA > 0) dot(p, 1.8, LIME, 0.6 * inA * (1 - 0.4 * (dd / R0)));
    }
    dot(O, 3, FG, clamp(b / 300));
    const label = (s: string, c: RGB, t0: number, t1: number) => {
      const al = clamp((b - t0) / 250) * (t1 ? 1 - clamp((b - t1 + 250) / 250) : 1);
      if (al > 0) text(s, VX + 12, VY + VH - 12, 10, c, al);
    };
    // the public basis: long and skewed
    const pubK = ease(clamp((b - 900) / 800));
    if (pubK > 0) {
      arrow(O, S(B1), BLUE, 0.95, pubK);
      arrow(O, S(B2), BLUE, 0.95, pubK);
    }
    label('the public basis: long, skewed vectors', BLUE, 1200, 2400);
    // the noisy target
    const tA = clamp((b - 2000) / 400);
    if (tA > 0) {
      ring(tp, 8 + 2 * Math.sin(b / 160), RED, 0.9 * tA, 2);
      dot(tp, 2.4, RED, tA);
      text('b = A·s + e', tp[0] - 16, tp[1] + 4, 10.5, RED, tA, { w: 600, align: 'right' });
    }
    label('a lattice point plus secret noise: which point?', RED, 2400, 3500);
    // the attack: round in the public basis's cell; it picks the wrong corner
    const pubCell = ease(clamp((b - 3300) / 600));
    if (pubCell > 0) outline(PUB_CELL, VIOLET, pubCell);
    probe(BAD, VIOLET, ease(clamp((b - 3900) / 450)), (p) => cross(p, VIOLET, 1));
    label('the attack rounds with the public basis: wrong point', VIOLET, 4100, 5100);
    label('2-D here. ML-KEM-768 hides it in 768 dimensions.', BLUE, 5100, 6600);
    // the secret: a short basis, whose small cell rounds to the right point
    const secK = ease(clamp((b - 6500) / 700));
    if (secK > 0) {
      outline(SEC_CELL, LIME, secK);
      probe(GOOD, LIME, ease(clamp((b - 7000) / 300)), (p) => ring(p, 9, LIME, 1, 2));
    }
    label('the secret short basis rounds to the right point', LIME, 7000, 0);
    ctx.restore();
    // the result
    const y = VY + VH + 40;
    const vA = clamp((b - 7400) / 350);
    if (vA > 0) {
      text('HOLDS', GX, y, 30, LIME, vA, { w: 700, font: SANS });
      text('No known quantum algorithm solves', GX + 112, y - 14, 10.5, FG, vA * 0.9);
      text('this efficiently. FIPS 203, NIST cat. 3.', GX + 112, y, 10.5, FG, vA * 0.9);
    }
    const kA = clamp((b - 7900) / 350);
    if (kA > 0 && k.match) {
      const w = text('encapsulate → decapsulate: secrets match ✓ ', GX, y + 26, 10.5, LIME, kA);
      text(`${k.ss.slice(0, 10)}…`, GX + w, y + 26, 10.5, DIM, kA);
    }
    foot('A 2-D picture of a 768-dimension problem. The key pair', 'and the encapsulation are real ML-KEM-768, made in your browser.');
  };

  const draw = (t: number) => {
    ctx.clearRect(0, 0, W, H);
    const act = t < ACT ? 0 : 1;
    const local = act === 0 ? t : t - ACT;
    ctx.globalAlpha = reduced ? 1 : clamp(Math.min(local / 350, (ACT - local) / 450));
    if (act === 0 && rsa) drawShor(local, rsa);
    else if (act === 1 && kem) drawLattice(local, kem);
    else {
      header(act);
      text('generating a key in your browser…', GX, GY + 4, 10.5, DIM, 1);
    }
    ctx.globalAlpha = 1;
  };

  let t = 0;
  cv.addEventListener('click', (e) => {
    const r = cv.getBoundingClientRect();
    const x = ((e.clientX - r.left) / r.width) * W;
    const y = ((e.clientY - r.top) / r.height) * H;
    if (y > 46) return;
    const i = tabs.findIndex(([a, b]) => x >= a && x <= b);
    if (i < 0) return;
    t = i === 0 ? 0 : ACT;
    if (reduced) draw(i === 0 ? ACT - 1 : CYCLE - 1);
  });

  (async () => {
    say('generating keys in your browser…');
    await Promise.race([document.fonts?.ready, new Promise((r) => setTimeout(r, 1200))]);
    try {
      await Promise.all([refreshRsa(), refreshKem()]);
    } catch {
      return say('Could not generate keys in this browser.');
    }
    if (reduced) return draw(ACT - 1);
    let visible = false;
    new IntersectionObserver((es) => es.forEach((en) => (visible = en.isIntersecting))).observe(host);
    let last = performance.now();
    let lastAct = 0;
    const frame = (now: number) => {
      const dt = Math.min(64, now - last);
      last = now;
      if (visible && !document.hidden) {
        t = (t + dt) % CYCLE;
        const act = t < ACT ? 0 : 1;
        // Fresh keys every loop: a new RSA key while the lattice plays, a new ML-KEM key while Shor does.
        if (act !== lastAct) {
          if (act === 1) void refreshRsa();
          else void refreshKem();
          lastAct = act;
        }
        draw(t);
      }
      requestAnimationFrame(frame);
    };
    requestAnimationFrame(frame);
  })();
}
