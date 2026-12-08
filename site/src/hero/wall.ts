// The hero: a cipher wall. Fourteen captured sessions, really encrypted in this browser: nine keyed
// with ECDH P-256, five with X25519MLKEM768. A simulated Q-Day turns the nine back into their
// secrets. Then PQCShift migrates the code, and the same nine, migrated, are re-encrypted with real hybrid
// keys, and the next Q-Day opens nothing. Between the two sits the fix: a file's flagged lines
// rewriting themselves to ML-KEM and ML-DSA, and pqcshift verify agreeing. That file, its scan and
// its verify output are real: copied from running pqcshift on it.
import { classical, hybrid } from './crypto';
import { AMBER, BLUE, churn, decode, DIM, ease, FG, foot, hex, LIME, live, mix, noise, RED, rgba, SANS, span, text, VIOLET, WHITE, W, type Ctx, type RGB, type Scene } from './fx';

const SECRETS = [
  'password=Summer2026!',
  'Authorization: Bearer eyJhbGciOiJSUzI1NiJ9',
  'card=4111 1111 1111 1111  exp=09/29',
  'wire $250,000 to acct 7731-0042',
  'GET /patients/88213/records',
  'otp=482913',
  'Q3 forecast: revenue -12% (embargoed)',
  'api_key=pk_9f2c71e0d4a8b3',
  'session=7f3a9c01 user=admin',
  'board minutes: acquisition approved',
  'dob=1984-03-12 policy=HX-88213',
  'ssh deploy key for prod-db-02',
  'salary review: +8% (confidential)',
  'BEGIN PRIVATE KEY (backup)',
];
const PQ = new Set([2, 6, 9, 11, 13]); // sessions that already use the hybrid
const ROWS = SECRETS.length;
const Y0 = 64;
const RH = 20.5;
const BX = 84;
const BW = 24;
const NB = 13;

// timeline
const REC = 0;
// before: record, then Q-Day reads the ECDH sessions · the fix · after: the same traffic, migrated
const Q1 = 3600;
const FIX = 8000;
const REW = 14200;
const Q2 = 17400;
const END = 19600;

type D = { first: string[][]; migrated: string[][] };

export const wall: Scene<D> = {
  duration: 23000,
  still: 22200,
  async prepare() {
    const first = await Promise.all(SECRETS.map(async (s, i) => hex((PQ.has(i) ? await hybrid(s) : await classical(s)).ct).slice(0, NB)));
    const migrated = await Promise.all(SECRETS.map(async (s, i) => (PQ.has(i) ? first[i] : hex((await hybrid(s)).ct).slice(0, NB))));
    return { first, migrated };
  },
  draw(ctx, t, d) {
    const second = t >= REW;
    const phase =
      t < Q1
        ? 'before: recording encrypted traffic'
        : t < FIX
          ? 'before: Q-Day (simulated)'
          : t < REW
            ? 'the fix: migrated with PQCShift'
            : t < Q2
              ? 'after: same traffic, migrated with PQCShift'
              : 'after: Q-Day (simulated)';
    text(ctx, phase, 22, 30, 11.5, (t >= Q1 && t < FIX) || t >= Q2 ? VIOLET : t >= FIX ? LIME : FG, 1, { w: 600 });
    const base = ctx.globalAlpha;
    ctx.globalAlpha = base * (1 - 0.9 * span(t, FIX, FIX + 500) * (1 - span(t, REW - 400, REW)));
    live(ctx, W - 22, 30);

    // Q-Day beams sweep left to right across the bytes.
    const beam = (q: number) => BX - 10 + (NB * BW + 20) * ease(span(t, q, q + 1400));
    const b1 = t >= Q1 && t < REW ? (t < Q1 + 1450 ? beam(Q1) : 9999) : -1;
    const b2 = t >= Q2 ? (t < Q2 + 1450 ? beam(Q2) : 9999) : -1;
    const bx = Math.max(b1, b2);
    const flash = Math.max(t >= Q1 ? 1 - (t - Q1) / 500 : 0, t >= Q2 ? 1 - (t - Q2) / 500 : 0);
    if (flash > 0) {
      ctx.fillStyle = rgba(VIOLET, 0.14 * Math.max(0, flash));
      ctx.fillRect(0, 0, W, 500);
    }

    let opened = 0;
    let sealed = 0;
    for (let r = 0; r < ROWS; r++) {
      const y = Y0 + r * RH;
      const pq = PQ.has(r) || second;
      const bytes = second ? d.migrated[r] : d.first[r];
      const appear = (second ? REW + 900 : REC + 150) + r * 120;
      // the protocol tag
      const migratedNow = second && !PQ.has(r);
      if (t > appear - 200 || (second && t > REW)) {
        const from = REW + 300 + r * 60;
        if (migratedNow && t < from - 260) text(ctx, 'ECDH', 22, y, 10, RED, 0.9, { w: 700 });
        else if (migratedNow) decode(ctx, 'ML-KEM', 22, y, 10, LIME, t, from, { per: 30, w: 700 });
        else text(ctx, pq ? 'ML-KEM' : 'ECDH', 22, y, 10, pq ? LIME : FG, pq ? 0.95 : 0.75, { w: 700 });
      }
      // a red decrypt after the first Q-Day, for classical rows
      const at = Q1 + 1500 + r * 110;
      const open = !second && !PQ.has(r) && t >= at - 400;
      if (!second && !PQ.has(r) && t >= Q1 + 1500) opened++;
      if (open) {
        decode(ctx, SECRETS[r], BX, y, 10.5, RED, t, at, { per: 16, lead: 400, w: 600, cw: 6.3 });
        if (t >= at) text(ctx, '✗', W - 22, y, 11, RED, span(t, at, at + 200), { align: 'right', w: 700 });
        continue;
      }
      if (pq && ((t >= Q1 + 1400 && !second) || t >= Q2 + 1400)) sealed++;
      ctx.font = `500 10.5px "JetBrains Mono", monospace`;
      ctx.textAlign = 'left';
      for (let i = 0; i < NB; i++) {
        const x = BX + i * BW;
        const lock = appear + i * 22;
        if (!second && t < appear - 250) continue;
        let s = bytes[i] ?? '··';
        let c = pq ? mix(FG, LIME, 0.35) : FG;
        let a = 0.6;
        // rewinding: the old bytes churn away before the migrated ones lock in
        if (second && t < lock) {
          s = churn(r * 31 + i, t) + churn(r * 31 + i + 7, t);
          c = migratedNow ? mix(RED, LIME, span(t, REW, lock)) : DIM;
          a = 0.7;
        } else if (!second && t < lock) {
          s = churn(r * 17 + i, t) + churn(r * 17 + i + 5, t);
          c = DIM;
          a = 0.7;
        } else if (t - lock < 110) {
          c = WHITE;
          a = 1;
        }
        // the living wall: a few cells re-hash for a moment, all the time
        if (t > lock + 200 && noise(r * 13 + i, Math.floor(t / 400)) > 0.93) {
          s = churn(r * 7 + i, t) + churn(r * 7 + i + 3, t);
          a = 0.45;
        }
        // under a Q-Day beam
        if (bx > 0 && x < bx && x > bx - 70) {
          s = churn(r * 53 + i, t, 'any') + churn(r * 53 + i + 1, t, 'any');
          c = pq ? LIME : VIOLET;
          a = 1;
        } else if (bx > 0 && x <= bx - 70 && !pq) {
          s = churn(r * 61 + i, t, 'any') + churn(r * 61 + i + 2, t, 'any');
          c = mix(VIOLET, RED, 0.5);
          a = 0.85;
        } else if (bx > 0 && x <= bx - 70 && pq) c = LIME;
        ctx.fillStyle = rgba(c, a);
        ctx.fillText(s, x, y);
      }
      if (pq && ((t >= Q1 + 1400 && !second) || t >= Q2 + 1400)) text(ctx, '✓', W - 22, y, 11, LIME, 1, { align: 'right', w: 700 });
    }

    // recording frame and counter
    const recording = (t < Q1) || (t > REW + 900 && t < Q2);
    if (recording) {
      const blink = Math.sin(t / 180) > 0 ? 1 : 0.35;
      ctx.strokeStyle = rgba(RED, 0.45);
      ctx.setLineDash([4, 4]);
      ctx.strokeRect(14, Y0 - 16, W - 28, ROWS * RH + 8);
      ctx.setLineDash([]);
      const n = Math.min(ROWS, Math.floor((t - (t < Q1 ? REC : REW + 900)) / 120) + 1);
      text(ctx, '●', 22, 362, 11, RED, blink);
      text(ctx, `recording · ${n} sessions captured · stored for later`, 38, 362, 10, RED, 1);
    }

    // verdicts
    const v1 = span(t, Q1 + 2600, Q1 + 3000) * (1 - span(t, FIX - 300, FIX));
    if (v1 > 0) {
      text(ctx, `${opened} of 14 read`, 22, 396, 24, RED, v1, { w: 700, font: SANS });
      text(ctx, 'Recorded today, decrypted on Q-Day.', 22, 418, 10.5, FG, v1 * 0.9);
      text(ctx, 'The five on ML-KEM stay sealed.', 22, 433, 10.5, LIME, v1 * 0.9);
    }
    const v2 = span(t, END, END + 400);
    if (v2 > 0) {
      text(ctx, `${sealed} of 14 sealed`, 22, 396, 24, LIME, v2, { w: 700, font: SANS });
      decode(ctx, 'Migrated with PQCShift and verified:', 22, 418, 10.5, FG, t, END + 200, { per: 14, cw: 6.3 });
      decode(ctx, 'recorded today, still sealed on Q-Day.', 22, 433, 10.5, FG, t, END + 700, { per: 14, cw: 6.3 });
    }
    ctx.globalAlpha = base;
    if (t >= FIX && t < REW) drawFix(ctx, t - FIX, base * (1 - span(t, REW - 400, REW)));
    if (t < FIX || t >= REW) foot(ctx, 'Simulated attack. Every session is really encrypted in your', 'browser: ECDH P-256 or X25519MLKEM768, then AES-256-GCM.');
    else foot(ctx, 'Real scan and verify output for this file. The sessions', 'above were really encrypted in your browser.');
  },
};

const BEFORE = `import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';

export function handshake(peerKey: Buffer) {
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.generateKeys();
  return ecdh.computeSecret(peerKey);
}

export function sign(claims: object, key: string) {
  return jwt.sign(claims, key, { algorithm: 'RS256' });
}

export const etag = (body: string) =>
  crypto.createHash('md5').update(body).digest('hex');`.split('\n');
const AFTER = `import crypto from 'node:crypto';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
export function handshake(peerKey: Uint8Array) {
  const kem = ml_kem768.encapsulate(peerKey);
  // send kem.cipherText to the peer
  return kem.sharedSecret;
}

export function sign(msg: Uint8Array, sk: Uint8Array) {
  return ml_dsa65.sign(msg, sk);
}

export const etag = (body: string) =>
  crypto.createHash('sha256').update(body).digest('hex');`.split('\n');

const FLAGGED = new Set([4, 10, 14]); // the lines pqcshift scan reports: ECDH, RS256, MD5

const KW = /\b(import|from|export|function|const|return)\b/g;
function colours(s: string): RGB[] {
  const out: RGB[] = Array.from(s, () => FG);
  const paint = (re: RegExp, c: RGB) => {
    for (const m of s.matchAll(re)) for (let i = m.index!; i < m.index! + m[0].length; i++) out[i] = c;
  };
  paint(KW, BLUE);
  paint(/'[^']*'/g, AMBER);
  paint(/\/\/.*$/g, DIM);
  return out;
}
const CB = BEFORE.map(colours);
const CA = AFTER.map(colours);

const LY = 86;
const LH = 15.5;
const CX = 46;
const CHW = 6;

/** The fix: the file's flagged lines rewrite themselves, then pqcshift verify agrees. */
function drawFix(ctx: Ctx, t: number, base: number) {
  const inA = span(t, 0, 450);
  ctx.globalAlpha = base * inA;
  ctx.fillStyle = 'rgba(10,14,22,0.92)';
  ctx.strokeStyle = rgba(DIM, 0.3);
  ctx.lineWidth = 1;
  ctx.beginPath();
  ctx.roundRect(14, 44, W - 28, 280, 10);
  ctx.fill();
  ctx.stroke();
  text(ctx, 'src/session.ts', 26, 63, 10, DIM);
  text(ctx, '3 findings', W - 26, 63, 10, RED, 1 - span(t, 2600, 2900), { align: 'right' });
  text(ctx, '3 verified', W - 26, 63, 10, LIME, span(t, 2600, 2900), { align: 'right' });
  for (let l = 0; l < 15; l++) {
    const y = LY + l * LH;
    const morph = 700 + l * 120;
    const done = t > morph + 700;
    if (FLAGGED.has(l)) {
      const c = done ? LIME : l === 14 ? AMBER : RED;
      ctx.fillStyle = rgba(c, done ? 0.1 : 0.13 + 0.05 * Math.sin(t / 200));
      ctx.fillRect(16, y - 11, W - 32, LH);
      ctx.fillStyle = rgba(c, 0.9);
      ctx.fillRect(16, y - 11, 2.5, LH);
    }
    text(ctx, String(l + 1), 38, y, 9.5, DIM, 0.7, { align: 'right' });
    ctx.font = `500 10px "JetBrains Mono", monospace`;
    ctx.textAlign = 'left';
    const b = BEFORE[l];
    const a = AFTER[l];
    for (let i = 0; i < Math.max(b.length, a.length); i++) {
      let ch: string;
      let col: RGB;
      let al = 1;
      if (t < morph || b[i] === a[i]) {
        ch = t < morph ? (b[i] ?? '') : (a[i] ?? '');
        col = t < morph ? CB[l][i] : CA[l][i];
      } else {
        const lock = morph + 250 + i * 6;
        if (t < lock) {
          ch = churn(l * 131 + i, t, 'any');
          col = mix(VIOLET, LIME, span(t, morph, lock));
          al = 0.85;
        } else {
          ch = a[i] ?? '';
          col = t - lock < 110 ? WHITE : CA[l][i];
        }
      }
      if (!ch || ch === ' ') continue;
      ctx.fillStyle = rgba(col, al);
      ctx.fillText(ch, CX + i * CHW, y);
    }
  }
  const py = 350;
  decode(ctx, '$ pqcshift verify', 22, py, 10.5, DIM, t, 3000, { per: 25 });
  decode(ctx, '✓ VERIFIED', 22, py + 30, 17, LIME, t, 3600, { per: 40, w: 700, cw: 10.2 });
  decode(ctx, '3 of 3 targeted findings resolved or', 142, py + 24, 10, FG, t, 4000, { per: 14, cw: 6 });
  decode(ctx, 'appropriately replaced; no regressions.', 142, py + 39, 10, FG, t, 4400, { per: 14, cw: 6 });
  const q = span(t, 5000, 5400);
  text(ctx, 'Quantum status before: vulnerable 2, reduced 1', 22, py + 70, 9.5, DIM, q);
  text(ctx, 'after: resistant 2, reduced 1', 22, py + 85, 9.5, LIME, q);
  ctx.globalAlpha = base;
}
