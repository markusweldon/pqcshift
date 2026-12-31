// Section animations: decoding text, the deadline rail, harvest-now-decrypt-later, and a live
// agent session. Each starts when it scrolls into view, pauses off screen, and shows its end state
// when the visitor prefers reduced motion.

const $ = <T extends Element = HTMLElement>(sel: string, root: ParentNode = document) => root.querySelector(sel) as T | null;
const $$ = <T extends Element = HTMLElement>(sel: string, root: ParentNode = document) => [...root.querySelectorAll(sel)] as T[];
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

function visibility(el: Element) {
  const state = { visible: false };
  new IntersectionObserver((es) => es.forEach((e) => (state.visible = e.isIntersecting))).observe(el);
  return state;
}

async function whenShown(state: { visible: boolean }) {
  while (!state.visible || document.hidden) await sleep(250);
}

const GLYPHS = '0123456789ABCDEF#%&*+<>/=';

/** Scramble each element's text, then lock it in left to right. */
function decode(els: HTMLElement[], reduced: boolean, ms = 1100) {
  if (reduced || !els.length) return;
  const texts = els.map((e) => e.textContent ?? '');
  const t0 = performance.now();
  const step = (now: number) => {
    const p = Math.min(1, (now - t0) / ms);
    els.forEach((e, i) => {
      const t = texts[i];
      const lock = Math.floor(p * (t.length + 1));
      e.textContent = [...t].map((ch, j) => (j < lock || ch === ' ' || ch === ',' || ch === '.' ? ch : GLYPHS[(Math.random() * GLYPHS.length) | 0])).join('');
    });
    if (p < 1) setTimeout(() => requestAnimationFrame(step), 45);
  };
  requestAnimationFrame(step);
}

const DAY = 86_400_000;
const fmt = new Intl.NumberFormat('en-US');

/** Days left until NIST disallows curves below 384 bits (after 2027) and, as planned, everything quantum-vulnerable (after 2032). */
function initRail(reduced: boolean) {
  const rail = $('#rail');
  if (!rail) return;
  const start = Date.UTC(2024, 7, 13); // FIPS 203, 204 and 205 published
  const dep = Date.UTC(2027, 11, 31);
  const dis = Date.UTC(2032, 11, 31);
  const now = Date.now();
  const at = (t: number) => `${(((t - start) / (dis - start)) * 100).toFixed(1)}%`;
  rail.style.setProperty('--now', at(Math.min(Math.max(now, start), dis)));
  const ticks = $$('.rail-tick', rail);
  if (ticks[1]) ticks[1].style.setProperty('--at', at(dep));
  const dDep = Math.max(0, Math.ceil((dep + DAY - now) / DAY));
  const dDis = Math.max(0, Math.ceil((dis + DAY - now) / DAY));
  const bDep = $('#rail-dep')!;
  const bDis = $('#rail-dis')!;
  const show = (k: number) => {
    bDep.textContent = fmt.format(Math.round(dDep * k));
    bDis.textContent = fmt.format(Math.round(dDis * k));
  };
  if (reduced) return show(1);
  show(0);
  onView(rail, () => {
    const t0 = performance.now();
    const step = (t: number) => {
      const p = Math.min(1, (t - t0) / 1500);
      show(1 - Math.pow(1 - p, 3));
      if (p < 1) requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
  }, 0.4);
}

/** Sessions are recorded today and opened whenever a quantum computer arrives. */
function initHarvest(reduced: boolean) {
  const hn = $('#hn');
  const n = $('#hn-n');
  const year = $('#hn-year');
  if (!hn || !n || !year) return;
  if (reduced) {
    n.textContent = 'every';
    hn.classList.add('qday');
    return;
  }
  const vis = visibility(hn);
  (async () => {
    for (;;) {
      await whenShown(vis);
      hn.classList.remove('qday');
      hn.classList.add('run');
      let count = 0;
      for (let y = new Date().getFullYear(), i = 0; i < 9; i++, y++) {
        year.textContent = `${y} · recording`;
        for (let k = 0; k < 5; k++) {
          count += 23 + ((Math.random() * 40) | 0);
          n.textContent = fmt.format(count);
          await sleep(110);
        }
      }
      hn.classList.remove('run');
      hn.classList.add('qday');
      await sleep(3400);
    }
  })();
}

type Line = { cls: 'ag' | 'pq' | 'md'; who: string; html: string; think?: number };
// What an agent sees through the MCP server. The results are the engine's own answers.
const SESSION: Line[] = [
  { cls: 'ag', who: 'agent', html: '<span class="call"><b>check_algorithm</b>("ES256", "authentication")</span>' },
  { cls: 'pq', who: 'pqcshift', html: '<span class="res"><b class="r">quantum: vulnerable</b> <span>· Shor recovers the private key (IR 8547 §4.1)</span></span>', think: 700 },
  { cls: 'ag', who: 'agent', html: '<span class="call"><b>check_algorithm</b>("ML-DSA-65", "authentication")</span>' },
  { cls: 'pq', who: 'pqcshift', html: '<span class="res"><b class="g">quantum: resistant</b> <span>· FIPS 204 · already post-quantum</span></span>', think: 700 },
  { cls: 'md', who: 'model', html: '<span class="edit">edits src/tokens.ts · jwt RS256 → ml_dsa65.sign</span>' },
  { cls: 'ag', who: 'agent', html: '<span class="call"><b>verify_migration</b>({ baseline_file: ".pqcshift/baseline.json" })</span>' },
  { cls: 'pq', who: 'pqcshift', html: '<span class="res"><b class="g">verified</b> <span>PQS-0d2e9c7e · RSA → ML-DSA-65 · 0 regressions</span></span>', think: 1100 },
  { cls: 'ag', who: 'agent', html: '<span class="call">reports the signer as migrated, <b>because verify agrees</b></span>' },
];

function initSession(reduced: boolean) {
  const log = $('#sess-log');
  if (!log) return;
  const add = (l: Line) => {
    const li = document.createElement('li');
    li.className = l.cls;
    li.innerHTML = `<span class="who">${l.who}</span><span>${l.html}</span>`;
    log.append(li);
    while (log.children.length > 9) log.firstElementChild?.remove();
    return li;
  };
  if (reduced) {
    SESSION.forEach(add);
    return;
  }
  const vis = visibility(log);
  (async () => {
    for (;;) {
      await whenShown(vis);
      log.replaceChildren();
      for (const l of SESSION) {
        await whenShown(vis);
        if (l.think) {
          const t = add({ cls: l.cls, who: l.who, html: '<span class="think"></span>' });
          await sleep(l.think);
          t.remove();
        }
        add(l);
        await sleep(l.cls === 'ag' ? 900 : 650);
      }
      await sleep(4200);
    }
  })();
}

export function initMotion(reduced: boolean) {
  const lime = $('#hero-lime');
  if (lime) setTimeout(() => decode([lime], reduced, 1000), 250);
  const facts = $('.facts');
  onView(facts, () => decode($$('.facts b'), reduced, 900), 0.5);
  for (const f of $$('.fork')) onView(f, () => f.classList.add('in'), 0.4);
  initRail(reduced);
  initHarvest(reduced);
  initSession(reduced);
}
