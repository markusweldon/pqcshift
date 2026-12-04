// The hero: a simulated scan, drawn as particles. Every dot is one cryptographic call.
//
//   scan     a beam sweeps the code; calls light up by status (quantum-vulnerable, broken today,
//            purpose unknown)
//   plan     they converge into the mark, broken-today first, then key exchange, then signatures
//   shift    a wave runs along the mark's arrow and shifts each call to its post-quantum target;
//            calls whose purpose is unknown are not guessed: they leave for "needs a decision"
//   verified the tile closes, the rescan agrees; then it dissolves and starts again
//
// The named chips are examples of what PQShift reports. It is a simulation, and says so.

const $ = <T extends Element = HTMLElement>(sel: string, root: ParentNode = document) => root.querySelector(sel) as T | null;
const $$ = <T extends Element = HTMLElement>(sel: string, root: ParentNode = document) => [...root.querySelectorAll(sel)] as T[];

// The mark's geometry, in its 64-unit tile (docs/brand/build.py).
const MARK_PATHS = ['M33.64 43.27 A15 15 0 1 1 43.27 33.64', 'M35 35 L49 49 M49 39.5 V49 H39.5'];

type RGB = [number, number, number];
const RED: RGB = [255, 123, 114];
const AMBER: RGB = [255, 190, 92];
const BLUE: RGB = [125, 178, 255];
const LIME: RGB = [198, 244, 50];
const WHITE: RGB = [245, 255, 220];
const CODE: RGB = [70, 80, 100];

type Cat = 'q' | 'b' | 'u'; // quantum-vulnerable, broken today, purpose unknown
const NAMED: { cat: Cat; lib: string; what: string; where: string; from: string; to: string; verdict: string }[] = [
  { cat: 'q', lib: 'jsonwebtoken', what: 'RS256 · signs tokens', where: 'src/auth/tokens.ts:14', from: "jwt.sign(claims, key, { algorithm: 'RS256' })", to: 'ML-DSA-65', verdict: 'verified · signature for signature' },
  { cat: 'q', lib: 'node:crypto', what: 'ECDH P-256 · key exchange', where: 'src/session.ts:31', from: "createECDH('prime256v1')", to: 'X25519MLKEM768 (hybrid)', verdict: 'first in the plan · harvest now, decrypt later' },
  { cat: 'b', lib: 'hashlib', what: 'MD5 · integrity', where: 'app/cache.py:9', from: 'hashlib.md5(body)', to: 'SHA-256', verdict: 'broken today · fix before anything else' },
  { cat: 'u', lib: 'cryptography', what: 'RSA-2048 · purpose unknown', where: 'keys/gen.py:4', from: 'rsa.generate_private_key(65537, 2048)', to: 'no target yet: sign or wrap keys?', verdict: 'needs a decision · never guessed' },
  { cat: 'q', lib: 'node-forge', what: 'RSA-OAEP · wraps keys', where: 'lib/vault.js:22', from: "pub.encrypt(dek, 'RSA-OAEP')", to: 'ML-KEM-768', verdict: 'verified · KEM for key transport' },
  { cat: 'q', lib: 'jose', what: 'ES256 · signs JWS', where: 'src/api/jws.ts:8', from: "setProtectedHeader({ alg: 'ES256' })", to: 'ML-DSA-44', verdict: 'ECDSA would be still-vulnerable' },
  { cat: 'b', lib: 'node:crypto', what: 'SHA-1 · signatures', where: 'src/legacy/sign.ts:5', from: "createSign('RSA-SHA1')", to: 'ML-DSA-65', verdict: 'broken today and quantum-vulnerable' },
  { cat: 'q', lib: 'cryptography', what: 'X25519 · key exchange', where: 'net/handshake.py:40', from: 'X25519PrivateKey.generate()', to: 'X25519MLKEM768 (hybrid)', verdict: 'classically fine · quantum-vulnerable' },
];

export function initHero(reduced: boolean) {
  const host = $('#qm');
  const cv = $<HTMLCanvasElement>('#qm-cv');
  const ctx = cv?.getContext('2d');
  if (!host || !cv || !ctx) return;
  const el = { q: $('#qm-q')!, b: $('#qm-b')!, u: $('#qm-u')!, p: $('#qm-p')!, bar: $$('.qm-bar i', host) };

  const W = 420;
  const H = 500;
  const S = 260; // the mark's size
  const O = (W - S) / 2;
  const C = W / 2;
  const dpr = Math.min(2, window.devicePixelRatio || 1);
  cv.width = W * dpr;
  cv.height = H * dpr;
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

  let dest: [number, number] = [W * 0.625, 430]; // the "needs a decision" counter, in canvas coordinates
  const measure = () => {
    const r = cv.getBoundingClientRect();
    if (!r.width) return;
    const sc = W / r.width;
    const b = el.u.getBoundingClientRect();
    dest = [(b.left + b.width / 2 - r.left) * sc, (b.top + b.height / 2 - r.top) * sc];
  };
  const fit = () => {
    const avail = host.parentElement?.clientWidth ?? W;
    host.style.setProperty('--ms', String(innerWidth >= 960 ? 1 : Math.min(1, avail / W)));
    measure();
  };
  fit();
  addEventListener('resize', fit, { passive: true });

  const T = { scan: 3400, plan: 2600, shift: 2000, hold: 3200, rel: 1100 };
  const T1 = T.scan;
  const T2 = T1 + T.plan;
  const T3 = T2 + T.shift;
  const T4 = T3 + T.hold;
  const CYCLE = T4 + T.rel;
  const FLASH = 220;
  const FLY = 1000;

  type Kind = 'mark' | 'edge';
  type P = { kind: Kind; cat: Cat; kex: boolean; tx: number; ty: number; a: number; r: number; w: number; d: number; ox: number; oy: number; found: number; hit: number };
  const pts: P[] = [];
  const add = (kind: Kind, cat: Cat, tx: number, ty: number) => {
    const kex = Math.random() < 0.42;
    // Plan order: broken today, then key exchange (harvest now, decrypt later), then signatures.
    const d = cat === 'b' ? Math.random() * 0.14 : cat === 'u' ? 0.15 + Math.random() * 0.3 : kex ? 0.12 + Math.random() * 0.18 : 0.3 + Math.random() * 0.22;
    pts.push({ kind, cat, kex, tx, ty, a: Math.random() * Math.PI * 2, r: 30 + Math.pow(Math.random(), 0.55) * 178, w: (0.16 + Math.random() * 0.5) * (Math.random() < 0.3 ? -1 : 1), d, ox: 0, oy: 0, found: -1, hit: -1 });
  };

  // Targets: the mark, rasterised and sampled into points.
  const oc = document.createElement('canvas');
  oc.width = S;
  oc.height = S;
  const o = oc.getContext('2d')!;
  const k = S / 64;
  o.setTransform(k, 0, 0, k, 0, 0);
  o.lineCap = 'round';
  o.lineJoin = 'round';
  o.lineWidth = 6.5;
  o.strokeStyle = '#fff';
  for (const d of MARK_PATHS) o.stroke(new Path2D(d));
  const px = o.getImageData(0, 0, S, S).data;
  const STEP = 4;
  const spots: [number, number][] = [];
  for (let y = STEP / 2; y < S; y += STEP)
    for (let x = STEP / 2; x < S; x += STEP)
      if (px[(Math.floor(y) * S + Math.floor(x)) * 4 + 3] > 140) spots.push([O + x + (Math.random() - 0.5), O + y + (Math.random() - 0.5)]);
  // Status comes in clusters, as in real code: a random field cut into bands, plus a share of noise.
  const ph = Array.from({ length: 4 }, () => Math.random() * Math.PI * 2);
  const field = (x: number, y: number) => Math.sin(x * 0.1 + ph[0]) + Math.sin(y * 0.09 + ph[1]) + Math.sin((x + y) * 0.07 + ph[2]) + 0.8 * Math.sin((x - y) * 0.12 + ph[3]);
  const vals = spots.map(([x, y]) => field(x, y)).sort((u, v) => u - v);
  const q78 = vals[Math.floor(vals.length * 0.78)];
  for (const [x, y] of spots) add('mark', Math.random() < 0.2 ? (Math.random() < 0.5 ? 'q' : 'b') : field(x, y) < q78 ? 'q' : 'b', x, y);
  // Purpose unknown: a few calls whose use the code doesn't show.
  for (let i = 0; i < 14; i++) {
    const [x, y] = spots[(Math.random() * spots.length) | 0];
    add('mark', 'u', x + 1.5, y - 1.5);
  }
  const N = pts.length;
  // The tile's outline: not a finding; it closes as the migration is verified.
  const R = 17.28 * k;
  const straight = S - 2 * R;
  const arc = (Math.PI * R) / 2;
  const L = 4 * straight + 4 * arc;
  const corner = (cx: number, cy: number, from: number, s: number): [number, number] => {
    const t = from + (s / arc) * (Math.PI / 2);
    return [cx + Math.cos(t) * R, cy + Math.sin(t) * R];
  };
  for (let s = 0; s < L; s += 6) {
    let q = s;
    let p: [number, number];
    if (q < straight) p = [O + R + q, O];
    else if ((q -= straight) < arc) p = corner(O + S - R, O + R, -Math.PI / 2, q);
    else if ((q -= arc) < straight) p = [O + S, O + R + q];
    else if ((q -= straight) < arc) p = corner(O + S - R, O + S - R, 0, q);
    else if ((q -= arc) < straight) p = [O + S - R - q, O + S];
    else if ((q -= straight) < arc) p = corner(O + R, O + S - R, Math.PI / 2, q);
    else if ((q -= arc) < straight) p = [O, O + S - R - q];
    else p = corner(O + R, O + R, Math.PI, q - straight);
    add('edge', 'q', p[0], p[1]);
  }

  // Named findings orbit with the swarm; hover one to pause and see its plan.
  let paused = false;
  const node = (tag: string, cls: string, text?: string) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined) n.textContent = text;
    return n;
  };
  const chips = NAMED.map((f, i) => {
    const chip = node('div', `qm-chip mono cat-${f.cat}`);
    const head = node('div', 'qc-head');
    head.append(node('i', ''), node('b', '', f.lib), ` ${f.what}`);
    const card = node('div', 'qc-card');
    card.append(node('div', 'qc-where', f.where), node('div', 'qc-from', `- ${f.from}`), node('div', 'qc-to', `+ ${f.to}`), node('div', 'qc-verdict', f.verdict));
    chip.append(head, card);
    chip.addEventListener('pointerenter', () => {
      paused = true;
      chip.classList.add('open');
    });
    chip.addEventListener('pointerleave', () => {
      paused = false;
      chip.classList.remove('open');
    });
    host.append(chip);
    return { el: chip, a: (i / NAMED.length) * Math.PI * 2 + 0.3, w: 0.12, s: 400 + i * 300, tx: C + (Math.random() - 0.5) * 80, ty: C + (Math.random() - 0.5) * 80 };
  });

  const clamp = (v: number) => (v < 0 ? 0 : v > 1 ? 1 : v);
  const ease = (v: number) => (v < 0.5 ? 4 * v * v * v : 1 - Math.pow(-2 * v + 2, 3) / 2);
  const mix = (a: RGB, b: RGB, t: number): RGB => [a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, a[2] + (b[2] - a[2]) * t];
  const COL: Record<Cat, RGB> = { q: RED, b: AMBER, u: BLUE };
  const fmt = new Intl.NumberFormat('en-US');
  const shown: Record<string, string> = {};
  const setText = (key: string, e: HTMLElement, v: string) => {
    if (shown[key] !== v) e.textContent = shown[key] = v;
  };
  const setW = (i: number, v: number) => {
    const w = `${((v / N) * 100).toFixed(2)}%`;
    if (shown[`b${i}`] !== w) el.bar[i].style.width = shown[`b${i}`] = w;
  };
  let phase = '';
  const setPhase = (n: string) => {
    if (n === phase) return;
    phase = n;
    host.classList.remove('p0', 'p1', 'p2', 'p3');
    host.classList.add(`p${n}`);
  };

  let mx = -999;
  let my = -999;
  const hero = host.closest('.hero') ?? document.body;
  hero.addEventListener('pointermove', (e) => {
    const r = cv.getBoundingClientRect();
    const sc = W / r.width;
    mx = ((e as PointerEvent).clientX - r.left) * sc;
    my = ((e as PointerEvent).clientY - r.top) * sc;
  });
  hero.addEventListener('pointerleave', () => (mx = my = -999));

  // The shift wave runs along the arrow: top-left to bottom-right.
  const diag = (x: number, y: number) => (x + y) / Math.SQRT2;
  const d0 = diag(O, O) - 14;
  const d1 = diag(O + S, O + S) + 14;
  const beamTop = 24;
  const beamBottom = 404;

  const draw = (t: number, now: number) => {
    ctx.globalCompositeOperation = 'destination-out';
    ctx.fillStyle = 'rgba(0,0,0,0.34)';
    ctx.fillRect(0, 0, W, H);
    ctx.globalCompositeOperation = 'source-over';
    const beamY = beamTop + (beamBottom - beamTop) * clamp(t / (T.scan * 0.86));
    const front = d0 + (d1 - d0) * clamp((t - T2) / T.shift);
    const n = { q: 0, b: 0, u: 0, p: 0 };
    for (const p of pts) {
      let col: RGB;
      let alpha = 1;
      let size = 0;
      let e = 0;
      let x: number;
      let y: number;
      let shiftOff = 0;
      if (p.kind === 'edge') {
        if (t < T1 + T.plan * 0.4 || t >= T4 + T.rel * 0.6) continue;
        alpha = t < T2 ? clamp((t - T1 - T.plan * 0.4) / (T.plan * 0.6)) * 0.6 : t >= T4 ? 1 - clamp((t - T4) / (T.rel * 0.6)) : 1;
        col = t >= T2 && diag(p.tx, p.ty) < front ? LIME : BLUE;
        x = p.tx;
        y = p.ty;
        e = 1;
      } else {
        const ang = p.a + (p.w * now) / 1000;
        const rr = p.r * (1 + 0.07 * Math.sin(now / 900 + p.a * 3));
        let sx = C + Math.cos(ang) * rr;
        let sy = C + Math.sin(ang) * rr * 0.88;
        if (t < 60) p.found = p.hit = -1;
        if (p.found < 0 && sy < beamY) p.found = t;
        const lit = p.found >= 0;
        col = lit ? COL[p.cat] : CODE;
        alpha = lit ? 0.5 + 0.5 * clamp((t - p.found) / 260) : 0.35;
        if (lit && t - p.found < 180) col = WHITE;
        let flying = false;
        if (t >= T1 && t < T2) {
          e = ease(clamp(((t - T1) / T.plan - p.d) / 0.38));
        } else if (t >= T2 && t < T4) {
          e = 1;
          const passed = diag(p.tx, p.ty) < front || t >= T3;
          if (passed) {
            if (p.hit < 0) p.hit = t;
            const since = t - p.hit;
            if (p.cat === 'u') {
              // Not guessed: it lights up and leaves for a person to decide.
              if (since >= FLASH + FLY) {
                n.u++;
                continue;
              }
              flying = true;
              n.u++;
              size = 3.2;
              if (since < FLASH) col = mix(WHITE, BLUE, since / FLASH);
              else {
                const u = ease((since - FLASH) / FLY);
                col = BLUE;
                sx = p.tx + (dest[0] - p.tx) * u;
                sy = p.ty + (dest[1] - p.ty) * u - Math.sin(u * Math.PI) * 36;
                e = 0;
              }
            } else {
              col = t < T3 && front - diag(p.tx, p.ty) < 12 ? WHITE : LIME;
              // The shift itself: a short step along the arrow.
              shiftOff = Math.sin(clamp(since / 320) * Math.PI) * 4.5;
            }
          }
        } else if (t >= T4) {
          if (p.cat === 'u') {
            n.u++;
            continue;
          }
          const u = clamp((t - T4) / T.rel);
          e = 1 - ease(u);
          col = mix(LIME, COL[p.cat], clamp(u * 1.4));
          alpha = 1 - u * 0.6;
        }
        if (!flying) {
          if (t >= T2 && t < T4 && p.hit >= 0) n.p++;
          else if (t >= T4) n.p++;
          else if (lit) n[p.cat]++;
        }
        const shimmer = e === 1 ? Math.sin(now / 260 + p.a * 9) * 0.35 : 0;
        x = sx + (p.tx - sx) * e + shimmer;
        y = sy + (p.ty - sy) * e;
      }
      const dx = x - mx;
      const dy = y - my;
      const dd = dx * dx + dy * dy;
      if (dd < 4900 && dd > 0.01) {
        const dist = Math.sqrt(dd);
        const f = (1 - dist / 70) * 16;
        p.ox += ((dx / dist) * f - p.ox) * 0.18;
        p.oy += ((dy / dist) * f - p.oy) * 0.18;
      } else {
        p.ox *= 0.9;
        p.oy *= 0.9;
      }
      x += p.ox + shiftOff;
      y += p.oy + shiftOff;
      const formed = e > 0.92;
      if (!size) size = p.kind === 'edge' ? 1.3 : formed ? 2.3 : 1.7;
      const a = (p.kind === 'edge' ? 0.55 : formed ? 0.95 : 0.8) * alpha;
      ctx.fillStyle = `rgba(${col[0] | 0},${col[1] | 0},${col[2] | 0},${a})`;
      ctx.fillRect(x - size / 2, y - size / 2, size, size);
    }
    // The scan beam.
    if (t < T.scan * 0.9) {
      const fade = 1 - clamp((t - T.scan * 0.82) / (T.scan * 0.08));
      const g = ctx.createLinearGradient(0, 0, W, 0);
      g.addColorStop(0, 'rgba(125,178,255,0)');
      g.addColorStop(0.5, `rgba(125,178,255,${0.7 * fade})`);
      g.addColorStop(1, 'rgba(125,178,255,0)');
      ctx.fillStyle = g;
      ctx.fillRect(10, beamY - 1, W - 20, 2);
      const g2 = ctx.createLinearGradient(0, beamY - 26, 0, beamY);
      g2.addColorStop(0, 'rgba(125,178,255,0)');
      g2.addColorStop(1, `rgba(125,178,255,${0.07 * fade})`);
      ctx.fillStyle = g2;
      ctx.fillRect(10, beamY - 26, W - 20, 26);
    }
    // The shift wave: a lime line across the arrow's direction.
    if (t >= T2 && t < T3) {
      const m = front * Math.SQRT2; // x + y on the front
      const ax = Math.max(O + 4, m - (O + S - 4));
      const bx = Math.min(O + S - 4, m - (O + 4));
      if (bx > ax) {
        ctx.strokeStyle = 'rgba(198,244,50,0.55)';
        ctx.lineWidth = 2;
        ctx.beginPath();
        ctx.moveTo(ax, m - ax);
        ctx.lineTo(bx, m - bx);
        ctx.stroke();
      }
    }
    // Verified: one ripple off the tile.
    if (t >= T3 && t < T3 + 1200) {
      const u = (t - T3) / 1200;
      const sc = 1 + u * 0.3;
      const half = (S * sc) / 2;
      const rr = R * sc;
      ctx.strokeStyle = `rgba(198,244,50,${0.5 * (1 - u)})`;
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      ctx.moveTo(C - half + rr, C - half);
      ctx.arcTo(C + half, C - half, C + half, C + half, rr);
      ctx.arcTo(C + half, C + half, C - half, C + half, rr);
      ctx.arcTo(C - half, C + half, C - half, C - half, rr);
      ctx.arcTo(C - half, C - half, C + half, C - half, rr);
      ctx.closePath();
      ctx.stroke();
    }
    for (const c of chips) {
      let op = 0;
      let x = 0;
      let y = 0;
      let sc = 1;
      if (t < T1 + T.plan * 0.5 && t >= c.s) {
        const ang = c.a + (c.w * now) / 1000;
        const inK = ease(clamp((t - c.s) / 700));
        const ox = C + Math.cos(ang) * (126 + (1 - inK) * 60);
        const oy = C + Math.sin(ang) * (170 + (1 - inK) * 40);
        const e = t < T1 ? 0 : ease(clamp((t - T1) / (T.plan * 0.5)));
        x = ox + (c.tx - ox) * e;
        y = oy + (c.ty - oy) * e;
        op = inK * (1 - e);
        sc = 1 - 0.55 * e;
      }
      c.el.style.opacity = op.toFixed(3);
      c.el.style.pointerEvents = op > 0.6 ? 'auto' : 'none';
      if (op > 0) c.el.style.transform = `translate(${x.toFixed(1)}px, ${y.toFixed(1)}px) translate(-50%, -50%) scale(${sc.toFixed(3)})`;
    }
    setText('q', el.q, fmt.format(n.q));
    setText('b', el.b, fmt.format(n.b));
    setText('u', el.u, fmt.format(n.u));
    setText('p', el.p, fmt.format(n.p));
    setW(0, n.q);
    setW(1, n.b);
    setW(2, n.u);
    setW(3, n.p);
    setPhase(t < T1 || t >= T4 ? '0' : t < T2 ? '1' : t < T3 + 400 ? '2' : '3');
  };

  if (reduced) {
    for (let i = 0; i < 16; i++) draw(T3 + 600 + i * 120, 0);
    return;
  }
  let visible = false;
  new IntersectionObserver((es) => es.forEach((en) => (visible = en.isIntersecting))).observe(host);
  let t = 300;
  let clock = 0;
  let last = performance.now();
  const frame = (now: number) => {
    const dt = Math.min(64, now - last);
    last = now;
    if (visible && !document.hidden && !paused) {
      t = (t + dt) % CYCLE;
      clock += dt;
      draw(t, clock);
    }
    requestAnimationFrame(frame);
  };
  requestAnimationFrame(frame);
}
