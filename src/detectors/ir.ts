/**
 * The language-neutral intermediate form. Language front-ends (JS/TS via Babel, Python via Lezer)
 * resolve imports, aliases and constants and emit CallSites; the shared rule table (src/rules)
 * turns CallSites into Observations. Adding a library is one rule, not one rule per language.
 *
 * Values are resolved only as far as the source proves them: anything dynamic is `unknown`.
 */
export type Value =
  | { kind: 'string'; value: string }
  | { kind: 'number'; value: number }
  | { kind: 'bool'; value: boolean }
  | { kind: 'null' }
  /** A reference to an imported symbol, e.g. `ssl.PROTOCOL_TLSv1` or `crypto.constants.RSA_PKCS1_PADDING`. */
  | { kind: 'ref'; api: string }
  /** A nested call whose callee resolved, e.g. `hashes.SHA256()` or `ec.SECP256R1()`. */
  | { kind: 'call'; api: string; args: Value[]; kwargs: Record<string, Value> }
  | { kind: 'object'; props: Record<string, Value>; spread: boolean }
  | { kind: 'array'; items: Value[] }
  | { kind: 'unknown'; text: string };

export interface CallSite {
  /** Fully qualified API: `crypto.createHash`, `jose.SignJWT().setProtectedHeader`, `hashlib.new`. */
  api: string;
  args: Value[];
  kwargs: Record<string, Value>;
  /** `new X()` in JS, or a class instantiation detected as such. */
  construct: boolean;
  line: number;
  column: number;
  endLine: number;
  endColumn: number;
  snippet: string;
  /** Python: the call's own text included `usedforsecurity=False`, etc. Detectors put language facts here. */
  inTestBlock: boolean;
}

/** An attribute assignment such as `ctx.minimum_version = ssl.TLSVersion.TLSv1`. */
export interface AssignSite {
  /** The attribute name being assigned. */
  attribute: string;
  value: Value;
  line: number;
  column: number;
  endLine: number;
  endColumn: number;
  snippet: string;
  inTestBlock: boolean;
}

export const unknown = (text: string): Value => ({ kind: 'unknown', text: text.length > 60 ? `${text.slice(0, 57)}...` : text });

export function str(v: Value | undefined): string | undefined {
  return v?.kind === 'string' ? v.value : undefined;
}

export function num(v: Value | undefined): number | undefined {
  return v?.kind === 'number' ? v.value : undefined;
}

export function prop(v: Value | undefined, ...path: string[]): Value | undefined {
  let cur = v;
  for (const p of path) {
    if (cur?.kind !== 'object') return undefined;
    cur = cur.props[p];
  }
  return cur;
}

/** The api of a ref or call value, for matching nested constructors like `hashes.SHA256()`. */
export function apiOf(v: Value | undefined): string | undefined {
  return v?.kind === 'ref' || v?.kind === 'call' ? v.api : undefined;
}

export function describe(v: Value | undefined): string {
  if (!v) return 'absent';
  switch (v.kind) {
    case 'string':
      return JSON.stringify(v.value);
    case 'number':
      return String(v.value);
    case 'bool':
      return String(v.value);
    case 'null':
      return 'null';
    case 'ref':
      return v.api;
    case 'call':
      return `${v.api}()`;
    case 'object':
      return '{...}';
    case 'array':
      return '[...]';
    case 'unknown':
      return v.text;
  }
}

/** One-line, bounded snippet; never more than 160 characters. */
export function oneLine(text: string): string {
  const s = text.replace(/\s+/g, ' ').trim();
  return s.length > 160 ? `${s.slice(0, 157)}...` : s;
}
