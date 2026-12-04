import './style.css';
import { SAMPLES } from './samples';

type Engine = typeof import('./engine');
type Finding = ReturnType<Engine['scanSnippets']>['findings'][number];

const reduced = matchMedia('(prefers-reduced-motion: reduce)').matches;
const $ = <T extends Element = HTMLElement>(sel: string, root: ParentNode = document) => root.querySelector(sel) as T | null;
const $$ = <T extends Element = HTMLElement>(sel: string, root: ParentNode = document) => [...root.querySelectorAll(sel)] as T[];
const esc = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

function onView(el: Element | null, cb: () => void, threshold = 0.3) {
  if (!el) return;
  const io = new IntersectionObserver((es) => {
    if (es.some((e) => e.isIntersecting)) {
      io.disconnect();
      cb();
    }
  }, { threshold });
  io.observe(el);
}

// ---------------------------------------------------------------- nav, reveal, tabs, copy
const nav = $('#nav');
const onScroll = () => nav?.classList.toggle('scrolled', scrollY > 8);
addEventListener('scroll', onScroll, { passive: true });
onScroll();

for (const el of $$('.reveal')) onView(el, () => el.classList.add('in'), 0.12);

for (const group of $$('.install')) {
  const tabs = $$<HTMLButtonElement>('.install-tabs button', group);
  const code = $('code', group);
  for (const t of tabs)
    t.addEventListener('click', () => {
      tabs.forEach((x) => x.setAttribute('aria-selected', String(x === t)));
      if (code) code.textContent = t.dataset.cmd ?? '';
    });
}

for (const btn of $$<HTMLButtonElement>('.copy')) {
  btn.addEventListener('click', async () => {
    const text = $(`#${btn.dataset.copyFrom}`)?.textContent ?? '';
    try {
      await navigator.clipboard.writeText(text);
      btn.textContent = 'Copied';
      btn.classList.add('done');
    } catch {
      btn.textContent = 'Select';
    }
    setTimeout(() => {
      btn.textContent = 'Copy';
      btn.classList.remove('done');
    }, 1600);
  });
}

// ---------------------------------------------------------------- hero lattice
// A skewed lattice. Some points are classical keys (red); a wave shifts them to their post-quantum
// replacement (lime), chosen by purpose, exactly as the migration plan would.
const PAIRS: [string, string][] = [
  ['RSA-2048 · sign', 'ML-DSA-65'],
  ['X25519 · kex', 'X25519MLKEM768'],
  ['ECDSA P-256', 'ML-DSA-44'],
  ['RS256 JWT', 'ML-DSA-65'],
  ['ECDH P-384', 'ML-KEM-1024'],
  ['RSA-OAEP · wrap', 'ML-KEM-768'],
];

function initLattice() {
  const canvas = $<HTMLCanvasElement>('#lattice');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  if (!ctx) return;
  let w = 0;
  let h = 0;
  const dpr = Math.min(devicePixelRatio || 1, 2);
  const N = 7;
  type P = { u: number; v: number; x: number; y: number; label?: [string, string]; phase: number };
  const pts: P[] = [];
  const chosen = [9, 16, 19, 30, 33, 38];
  for (let j = 0; j < N; j++) for (let i = 0; i < N; i++) pts.push({ u: i, v: j, x: 0, y: 0, phase: Math.random() * Math.PI * 2 });
  chosen.forEach((k, n) => (pts[k].label = PAIRS[n]));
  const fit = () => {
    const r = canvas.getBoundingClientRect();
    w = r.width;
    h = r.height;
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  };
  fit();
  addEventListener('resize', fit, { passive: true });
  let mx = -999;
  let my = -999;
  canvas.parentElement?.addEventListener('pointermove', (e) => {
    const r = canvas.getBoundingClientRect();
    mx = e.clientX - r.left;
    my = e.clientY - r.top;
  });
  canvas.parentElement?.addEventListener('pointerleave', () => (mx = my = -999));

  const CYCLE = 9000;
  const t0 = performance.now();
  const frame = (now: number) => {
    const t = reduced ? CYCLE * 0.62 : (now - t0) % CYCLE;
    // wave position from -0.2 to 1.3 over the first 60% of the cycle, then hold, then fade back
    const wave = t < CYCLE * 0.6 ? -0.2 + (t / (CYCLE * 0.6)) * 1.5 : t < CYCLE * 0.9 ? 1.3 : 1.3;
    const reset = t > CYCLE * 0.9 ? (t - CYCLE * 0.9) / (CYCLE * 0.1) : 0;
    ctx.clearRect(0, 0, w, h);
    const pad = w * 0.1;
    const step = (w - pad * 2) / (N - 1);
    const skew = step * 0.32;
    for (const p of pts) {
      const wob = reduced ? 0 : Math.sin(now / 1400 + p.phase) * 1.6;
      p.x = pad + p.u * step + (p.v - (N - 1) / 2) * skew * 0.5 - skew * 0.25 + wob;
      p.y = (h - (N - 1) * step * 0.92) / 2 + p.v * step * 0.92 + Math.cos(now / 1700 + p.phase) * (reduced ? 0 : 1.6);
    }
    const shifted = (p: P) => (p.u + p.v) / (2 * (N - 1)) < wave && reset < 0.5;
    // links
    ctx.lineWidth = 1;
    for (const p of pts) {
      for (const [du, dv] of [[1, 0], [0, 1], [1, -1]] as const) {
        const q = pts.find((x) => x.u === p.u + du && x.v === p.v + dv);
        if (!q) continue;
        const on = shifted(p) && shifted(q);
        ctx.strokeStyle = on ? 'rgba(198,244,50,0.20)' : 'rgba(242,245,250,0.07)';
        ctx.beginPath();
        ctx.moveTo(p.x, p.y);
        ctx.lineTo(q.x, q.y);
        ctx.stroke();
      }
    }
    // points and labels
    ctx.font = '500 11px "JetBrains Mono", ui-monospace, monospace';
    ctx.textBaseline = 'middle';
    for (const p of pts) {
      const front = Math.abs((p.u + p.v) / (2 * (N - 1)) - wave) < 0.07 && reset === 0;
      const near = Math.hypot(p.x - mx, p.y - my) < 60 || front;
      const on = shifted(p);
      if (!p.label) {
        ctx.fillStyle = on ? 'rgba(198,244,50,0.55)' : near ? 'rgba(242,245,250,0.6)' : 'rgba(242,245,250,0.22)';
        ctx.beginPath();
        ctx.arc(p.x, p.y, near ? 2.6 : 1.8, 0, Math.PI * 2);
        ctx.fill();
        continue;
      }
      const color = on ? '#C6F432' : '#FF7B72';
      ctx.shadowColor = color;
      ctx.shadowBlur = near ? 26 : 16;
      ctx.fillStyle = color;
      ctx.beginPath();
      ctx.arc(p.x, p.y, near ? 6 : 5, 0, Math.PI * 2);
      ctx.fill();
      ctx.shadowBlur = 0;
      const text = on ? p.label[1] : p.label[0];
      const tw = ctx.measureText(text).width;
      const lx = Math.min(w - tw - 22, p.x + 12);
      const ly = p.y - 16;
      ctx.fillStyle = 'rgba(15,20,31,0.92)';
      ctx.strokeStyle = on ? 'rgba(198,244,50,0.45)' : 'rgba(255,123,114,0.45)';
      ctx.beginPath();
      ctx.roundRect(lx, ly - 10, tw + 14, 20, 10);
      ctx.fill();
      ctx.stroke();
      ctx.fillStyle = color;
      ctx.fillText(text, lx + 7, ly + 0.5);
    }
    if (!reduced) requestAnimationFrame(frame);
  };
  requestAnimationFrame(frame);
}
initLattice();

// ---------------------------------------------------------------- engine (loaded on demand)
let enginePromise: Promise<Engine> | null = null;
const engine = () => (enginePromise ??= import('./engine'));

// ---------------------------------------------------------------- playground
const KW = new Set(['import', 'from', 'export', 'const', 'let', 'function', 'return', 'def', 'class', 'as', 'new', 'await', 'async', 'if', 'else', 'for', 'in', 'None', 'True', 'False', 'with', 'try', 'except', 'default']);

function highlight(src: string, marks: Map<number, string>): string {
  const lines = src.split('\n');
  return lines
    .map((line, i) => {
      let out = '';
      const re = /(\/\/.*$|#.*$)|('(?:[^'\\]|\\.)*'?|"(?:[^"\\]|\\.)*"?|`(?:[^`\\]|\\.)*`?)|\b(\d+)\b|\b([A-Za-z_]\w*)\b/g;
      let last = 0;
      for (const m of line.matchAll(re)) {
        out += esc(line.slice(last, m.index));
        const [t, c, s, n, word] = m;
        if (c) out += `<span class="tk-c">${esc(c)}</span>`;
        else if (s) out += `<span class="tk-s">${esc(s)}</span>`;
        else if (n) out += `<span class="tk-n">${n}</span>`;
        else if (word && KW.has(word)) out += `<span class="tk-k">${word}</span>`;
        else out += esc(t);
        last = (m.index ?? 0) + t.length;
      }
      out += esc(line.slice(last)) || ' ';
      const mk = marks.get(i + 1);
      return mk !== undefined ? `<span class="line-hit ${mk}">${out}</span>` : out;
    })
    .join('\n');
}

const tone = (f: Finding): string => {
  if (f.migration.action === 'investigate') return 'q';
  if (f.quantum === 'vulnerable' || f.classical === 'broken' || f.classical === 'weak') return '';
  return 'ok';
};

function initPlay() {
  const code = $<HTMLTextAreaElement>('#code');
  const hl = $('#hl');
  const gutter = $('#gutter');
  const tabs = $('#samples');
  const pathEl = $('#play-path');
  const list = $('#findings');
  const tally = $('#tally');
  const asof = $<HTMLSelectElement>('#asof');
  const packsEl = $('#packs');
  if (!code || !hl || !gutter || !tabs || !list || !tally || !asof || !packsEl || !pathEl) return;
  const now = new Date();
  asof.options[0].value = `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}-${String(now.getDate()).padStart(2, '0')}`;

  let current = SAMPLES[0];
  const edits = new Map<string, string>();
  const active = new Set(['pqshift-baseline', 'nist-ir-8547']);
  let marks = new Map<number, string>();
  let open: string | null = null;

  tabs.innerHTML = SAMPLES.map((s, i) => `<button role="tab" aria-selected="${i === 0}" data-id="${s.id}">${esc(s.label)}</button>`).join('');
  const packIds = ['pqshift-baseline', 'nist-ir-8547', 'us-omb-m-26-15', 'cnsa-2.0'];
  packsEl.innerHTML = packIds.map((p) => `<button aria-pressed="${active.has(p)}" data-pack="${p}">${p}</button>`).join('');

  const paint = () => {
    hl.innerHTML = highlight(code.value, marks);
    const n = code.value.split('\n').length;
    gutter.innerHTML = Array.from({ length: n }, (_, i) => {
      const m = marks.get(i + 1);
      return `<b class="${m !== undefined ? `hit ${m}` : ''}">${i + 1}</b>`;
    }).join('');
    code.style.height = '0px';
    code.style.width = '100%';
    code.style.height = `${Math.max(code.scrollHeight, 380)}px`;
    code.style.width = `${Math.max(code.scrollWidth, code.parentElement?.clientWidth ?? 0)}px`;
  };

  const level = (f: Finding, e: Engine) => e.worst(f.policy);

  const run = async () => {
    const e = await engine();
    let r: ReturnType<Engine['scanSnippets']>;
    try {
      r = e.scanSnippets([{ path: current.path, source: code.value }], { asOf: asof.value, policies: packIds.filter((p) => active.has(p)) });
    } catch (err) {
      tally.textContent = `Could not scan: ${err instanceof Error ? err.message : String(err)}`;
      return;
    }
    marks = new Map(r.findings.map((f) => [f.location.line, tone(f)]));
    paint();
    const s = r.summary;
    const lv = s.byPolicyLevel;
    tally.innerHTML =
      `<span><b>${s.total}</b> usage${s.total === 1 ? '' : 's'}</span>` +
      `<span class="c-red"><b>${s.byQuantum.vulnerable}</b> quantum-vulnerable</span>` +
      `<span class="c-red"><b>${s.byClassical.broken + s.byClassical.weak}</b> broken/weak today</span>` +
      `<span class="c-lime"><b>${s.byQuantum.resistant + s.byQuantum.hybrid}</b> post-quantum</span>` +
      `<span class="c-dim">${lv.error} errors · ${lv.warning} warnings</span>` +
      (r.parseErrors.length ? `<span class="c-amber">parse error: results may be partial</span>` : '');
    if (!r.findings.length) {
      list.innerHTML = `<li class="empty">No cryptographic calls found. Try <code>createHash('sha1')</code> or <code>jwt.sign(c, k, { algorithm: 'RS256' })</code>.</li>`;
      return;
    }
    const order = (f: Finding) => ({ 'replace-now': 0, 'migrate-pqc': 1, 'enable-hybrid': 1, strengthen: 2, investigate: 3, retain: 4, none: 5 })[f.migration.action] ?? 5;
    const fs = [...r.findings].sort((a, b) => order(a) - order(b) || a.location.line - b.location.line);
    list.innerHTML = fs
      .map((f) => {
        const lvl = level(f, e);
        const params = e.paramsLabel(f.params);
        const what = `${f.algorithm ?? 'Unresolved'}${params ? ` (${params})` : ''}`;
        const q = f.quantum === 'vulnerable' ? 'red' : f.quantum === 'resistant' || f.quantum === 'hybrid' ? 'lime' : '';
        const c = f.classical === 'broken' || f.classical === 'weak' ? 'red' : f.classical === 'acceptable' ? 'lime' : '';
        const tags = [
          `<span class="tg blue">${esc(e.purposeLabel(f.purpose))}</span>`,
          `<span class="tg ${q}">quantum: ${f.quantum}</span>`,
          `<span class="tg ${c}">classical: ${f.classical === 'acceptable' ? 'adequate' : f.classical}</span>`,
          lvl !== 'pass' ? `<span class="tg lvl-${lvl}">${lvl}</span>` : '',
        ].join('');
        const pol = f.policy.filter((p) => p.level !== 'pass').map((p) => `<li><b class="mono">${esc(p.rule)}</b> ${esc(p.level)}: ${esc(p.message)}</li>`).join('');
        const steps = f.migration.steps.slice(0, 3).map((s) => `<li>${esc(s)}</li>`).join('');
        const qs = f.migration.openQuestions.slice(0, 3).map((s) => `<li>${esc(s)}</li>`).join('');
        return `<li class="fd ${tone(f)}${open === f.fingerprint ? ' on' : ''}" data-fp="${f.fingerprint}" data-line="${f.location.line}" tabindex="0">
          <div class="fd-top"><span class="fd-id mono">${f.id}</span><span class="fd-what">${esc(what)}</span><span class="fd-where mono">:${f.location.line}</span></div>
          <div class="fd-tags">${tags}</div>
          <p class="fd-sum">${esc(f.migration.summary)}</p>
          ${f.migration.targets.length ? `<p class="fd-to">→ ${esc(f.migration.targets.slice(0, 2).join(' · '))}</p>` : ''}
          <div class="fd-more">
            <p class="small">${esc(f.quantumReason)} ${esc(f.classicalReason)}</p>
            ${f.notes.length ? `<p class="small c-amber">${esc(f.notes.join(' '))}</p>` : ''}
            ${steps ? `<b class="small">Steps</b><ul>${steps}</ul>` : ''}
            ${qs ? `<b class="small">Find out first</b><ul>${qs}</ul>` : ''}
            ${pol ? `<b class="small">Policy</b><ul>${pol}</ul>` : ''}
          </div>
        </li>`;
      })
      .join('');
  };

  let timer = 0;
  const schedule = () => {
    clearTimeout(timer);
    timer = window.setTimeout(run, 140);
  };

  const load = (id: string) => {
    if (current) edits.set(current.id, code.value);
    current = SAMPLES.find((s) => s.id === id) ?? SAMPLES[0];
    code.value = edits.get(current.id) ?? current.source;
    pathEl.textContent = current.path;
    $$<HTMLButtonElement>('button', tabs).forEach((b) => b.setAttribute('aria-selected', String(b.dataset.id === id)));
    marks = new Map();
    open = null;
    paint();
    run();
  };

  tabs.addEventListener('click', (e) => {
    const b = (e.target as HTMLElement).closest<HTMLButtonElement>('button');
    if (b?.dataset.id) load(b.dataset.id);
  });
  packsEl.addEventListener('click', (e) => {
    const b = (e.target as HTMLElement).closest<HTMLButtonElement>('button');
    const p = b?.dataset.pack;
    if (!b || !p) return;
    if (active.has(p)) active.delete(p);
    else active.add(p);
    b.setAttribute('aria-pressed', String(active.has(p)));
    run();
  });
  asof.addEventListener('change', run);
  code.addEventListener('input', () => {
    paint();
    schedule();
  });
  code.addEventListener('keydown', (e) => {
    if (e.key === 'Tab' && !e.shiftKey) {
      e.preventDefault();
      code.setRangeText('  ', code.selectionStart, code.selectionEnd, 'end');
      paint();
      schedule();
    }
  });
  const toggle = (li: HTMLElement) => {
    open = li.classList.toggle('on') ? li.dataset.fp ?? null : null;
    $$('.fd', list).forEach((x) => x !== li && x.classList.remove('on'));
  };
  list.addEventListener('click', (e) => {
    const li = (e.target as HTMLElement).closest<HTMLElement>('.fd');
    if (li) toggle(li);
  });
  list.addEventListener('keydown', (e) => {
    const li = (e.target as HTMLElement).closest<HTMLElement>('.fd');
    if (li && (e.key === 'Enter' || e.key === ' ')) {
      e.preventDefault();
      toggle(li);
    }
  });

  code.value = current.source;
  pathEl.textContent = current.path;
  paint();
  // Load the engine when the demo is near, not on first paint.
  const io = new IntersectionObserver((es) => {
    if (es.some((x) => x.isIntersecting)) {
      io.disconnect();
      run();
      checkAlg();
    }
  }, { rootMargin: '600px 0px' });
  io.observe(code);

  // check_algorithm
  const alg = $<HTMLInputElement>('#alg');
  const purpose = $<HTMLSelectElement>('#alg-purpose');
  const out = $('#alg-out');
  const checkAlg = async () => {
    if (!alg || !out || !purpose) return;
    const e = await engine();
    const r = e.checkAlgorithm(alg.value, (purpose.value || undefined) as Parameters<Engine['checkAlgorithm']>[1]);
    if (!r.recognized || !r.finding) {
      out.innerHTML = `<span class="c-amber">${esc(r.message ?? 'Not recognized.')}</span>`;
      return;
    }
    const f = r.finding;
    const params = e.paramsLabel(f.params);
    const q = f.quantum === 'vulnerable' ? 'red' : f.quantum === 'resistant' || f.quantum === 'hybrid' ? 'lime' : '';
    const c = f.classical === 'broken' || f.classical === 'weak' ? 'red' : f.classical === 'acceptable' ? 'lime' : '';
    out.innerHTML =
      `<span class="co-name">${esc(f.algorithm ?? '')}${params ? ` <span class="dim">(${esc(params)})</span>` : ''}</span>` +
      `<span class="tg blue">${esc(e.purposeLabel(f.purpose))}</span><span class="tg ${q}">quantum: ${f.quantum}</span><span class="tg ${c}">classical: ${f.classical === 'acceptable' ? 'adequate' : f.classical}</span>` +
      `<span>${esc(f.migration.summary)}</span>` +
      (f.migration.targets.length ? `<span class="c-lime mono small">→ ${esc(f.migration.targets.slice(0, 2).join(' · '))}</span>` : '');
  };
  let at = 0;
  alg?.addEventListener('input', () => {
    clearTimeout(at);
    at = window.setTimeout(checkAlg, 120);
  });
  purpose?.addEventListener('change', checkAlg);
  for (const b of $$<HTMLButtonElement>('.check-try button'))
    b.addEventListener('click', () => {
      if (alg) alg.value = b.dataset.alg ?? '';
      checkAlg();
    });
}
initPlay();

// ---------------------------------------------------------------- verify terminal
// Real output, copied from the CLI: the Node sample, a baseline, three changes, then `pqshift verify`.
type Seg = [string, string?];
const TERM: { cmd?: string; out?: Seg[][]; pause?: number }[] = [
  { cmd: 'pqshift baseline create' },
  { out: [[['Wrote a baseline of 4 findings to .pqshift/baseline.json', 't-dim']]] },
  { out: [[['# change the code: RS256 → ES256, MD5 → SHA-256, createSign RSA → ml_dsa65.sign', 't-dim']]] },
  { cmd: 'pqshift verify' },
  {
    out: [
      [['✗ NOT VERIFIED', 't-red t-b'], ['  2 of 4 targeted findings resolved or appropriately replaced; 2 open or rejected; 0 regressions.']],
      [['']],
      [['  still-vulnerable ', 't-red'], ['PQS-4e7e1d5c', 't-blue'], ['  RSA (PKCS1V15, SHA-256) for signatures / authentication → ECDSA (P-256, SHA-256) for signatures / authentication'], ['  src/tokens.ts:9', 't-dim']],
      [['                   ECDSA (P-256, SHA-256) for signatures / authentication is still quantum-vulnerable.', 't-dim']],
      [['  verified         ', 't-lime'], ['PQS-7ab1c434', 't-blue'], ['  MD5 for integrity → SHA-256 for integrity'], ['  src/tokens.ts:13', 't-dim']],
      [['                   Replaced by SHA-256 for integrity, classically acceptable.', 't-dim']],
      [['  verified         ', 't-lime'], ['PQS-0d2e9c7e', 't-blue'], ['  RSA (SHA-256) for signatures / authentication → ML-DSA (ML-DSA-65) for signatures / authentication'], ['  src/tokens.ts:17', 't-dim']],
      [['                   Replaced by ML-DSA (ML-DSA-65) for signatures / authentication (resistant).', 't-dim']],
      [['  open             ', 't-amber'], ['PQS-870b761e', 't-blue'], ['  RSA (2048-bit) for unknown purpose'], ['  src/tokens.ts:4', 't-dim']],
      [['                   Unchanged.', 't-dim']],
      [['']],
      [['Quantum status before: vulnerable 3, reduced 1  after: vulnerable 2, resistant 2, reduced 1']],
      [['exit 1', 't-dim']],
    ],
  },
];

function initTerm() {
  const body = $('#term-body');
  const replay = $('#term-replay');
  if (!body) return;
  const line = (segs: Seg[]) => segs.map(([t, c]) => (c ? `<span class="${c}">${esc(t)}</span>` : esc(t))).join('');
  const instant = () => {
    body.innerHTML = TERM.map((s) => (s.cmd ? `<span class="t-lime">$</span> ${esc(s.cmd)}` : (s.out ?? []).map(line).join('\n'))).join('\n');
  };
  let token = 0;
  const play = async () => {
    const my = ++token;
    body.innerHTML = '';
    let html = '';
    for (const s of TERM) {
      if (my !== token) return;
      if (s.cmd) {
        html += `${html ? '\n' : ''}<span class="t-lime">$</span> `;
        for (let i = 1; i <= s.cmd.length; i++) {
          if (my !== token) return;
          body.innerHTML = html + esc(s.cmd.slice(0, i)) + '<span class="cur"></span>';
          await sleep(22);
        }
        html += esc(s.cmd);
        body.innerHTML = html;
        await sleep(s.pause ?? 280);
      } else {
        for (const l of s.out ?? []) {
          if (my !== token) return;
          html += `\n${line(l)}`;
          body.innerHTML = html;
          await sleep(70);
        }
        await sleep(200);
      }
    }
    body.innerHTML = html + '\n<span class="t-lime">$</span> <span class="cur"></span>';
  };
  if (reduced) instant();
  else onView(body, play, 0.4);
  replay?.addEventListener('click', () => (reduced ? instant() : play()));
}
initTerm();
