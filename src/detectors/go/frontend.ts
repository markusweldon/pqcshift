/**
 * Go front-end. Parses with @lezer/go (pure JS, error-tolerant; the scanned code is never compiled
 * or run), resolves imports and their local names, follows package-level and function-level names
 * assigned exactly once, and emits CallSites for package function calls, method calls on values
 * that came from one (`ecdh.P256().GenerateKey`), and composite literals such as `tls.Config{...}`.
 *
 * APIs are named by import path: `crypto/rsa.GenerateKey`. A trailing major-version element is
 * dropped (`github.com/golang-jwt/jwt/v5` is `github.com/golang-jwt/jwt`), so a rule covers every
 * major version that keeps the API.
 *
 * Two kinds of later call are folded into the call that made their value, so one cipher is one
 * finding: methods on it (`block.Encrypt(...)`, kwarg `.Encrypt`), and mode constructors given it
 * (`cipher.NewGCM(block)`, kwarg `.mode`).
 */
import { parser } from '@lezer/go';
import type { SyntaxNode } from '@lezer/common';
import { oneLine, unknown, type AssignSite, type CallSite, type Value } from '../ir';

type Binding = { kind: 'api'; api: string } | { kind: 'value'; node: SyntaxNode; scope: Scope } | { kind: 'opaque' };

interface Scope {
  parent?: Scope;
  bindings: Map<string, Binding>;
  counts: Map<string, number>;
}

export interface GoFrontendOptions {
  wanted: (api: string) => boolean;
  /** Method names on a value that came from a reported call; their arguments are attached to it. */
  followUps: ReadonlySet<string>;
  /** Calls that wrap a value from a reported call and are folded into it: api -> kwarg value. */
  absorb: Readonly<Record<string, string>>;
  /** Struct fields whose assignments are reported: `cfg.MinVersion = tls.VersionTLS10`. */
  attributes: ReadonlySet<string>;
}

export interface GoFrontendResult {
  calls: CallSite[];
  assigns: AssignSite[];
  imports: Set<string>;
  errors: number;
}

const MAX_DEPTH = 8;

/** `github.com/golang-jwt/jwt/v5` -> `github.com/golang-jwt/jwt`. */
export function goImportPath(path: string): string {
  return path.replace(/\/v\d+$/, '');
}

/** The package name Go gives an import without an alias: the last path element, minus a version. */
function defaultName(path: string): string {
  const parts = goImportPath(path).split('/');
  const last = parts[parts.length - 1];
  return last.replace(/^go-/, '').replace(/[.-].*$/, '');
}

export function analyzeGo(source: string, opts: GoFrontendOptions): GoFrontendResult {
  const tree = parser.parse(source);
  const calls: CallSite[] = [];
  const assigns: AssignSite[] = [];
  const imports = new Set<string>();
  let errors = 0;
  const lineStarts = [0];
  for (let i = 0; i < source.length; i++) if (source.charCodeAt(i) === 10) lineStarts.push(i + 1);
  const pos = (offset: number) => {
    let lo = 0;
    let hi = lineStarts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (lineStarts[mid] <= offset) lo = mid;
      else hi = mid - 1;
    }
    return { line: lo + 1, column: offset - lineStarts[lo] + 1 };
  };
  const text = (n: SyntaxNode) => source.slice(n.from, n.to);
  const kids = (n: SyntaxNode): SyntaxNode[] => {
    const out: SyntaxNode[] = [];
    for (let c = n.firstChild; c; c = c.nextSibling) if (c.name !== 'LineComment' && c.name !== 'BlockComment') out.push(c);
    return out;
  };
  const key = (n: SyntaxNode) => n.from * 1e6 + n.to;

  // ---------------- scopes and declarations ----------------
  const newScope = (parent?: Scope): Scope => ({ parent, bindings: new Map(), counts: new Map() });
  const scopeOf = new Map<number, Scope>();
  const root = newScope();
  const reassigned = new Set<string>();

  function declare(scope: Scope, name: string, b: Binding) {
    if (name === '_') return;
    scope.counts.set(name, (scope.counts.get(name) ?? 0) + 1);
    scope.bindings.set(name, b);
  }

  function declareImport(spec: SyntaxNode) {
    const parts = kids(spec);
    const str = parts.find((p) => p.name === 'String');
    if (!str) return;
    const raw = goString(text(str));
    if (raw.kind !== 'string') return;
    const path = raw.value;
    imports.add(goImportPath(path));
    const alias = parts.find((p) => p.name === 'DefName');
    if (parts.some((p) => p.name === '.')) return; // dot import: names are not qualified; not followed
    const local = alias ? text(alias) : defaultName(path);
    if (local === '_') return;
    root.bindings.set(local, { kind: 'api', api: goImportPath(path) });
  }

  /** `a, b := f()` binds a to the call (its first result) and b to nothing known. */
  function declareSpec(parts: SyntaxNode[], scope: Scope, isConst: boolean) {
    const names = parts.filter((p) => p.name === 'DefName');
    const op = parts.findIndex((p) => p.name === '=' || p.name === ':=');
    const values = op >= 0 ? parts.slice(op + 1).filter((p) => p.name !== ',') : [];
    names.forEach((nm, i) => {
      const v = values.length === names.length ? values[i] : i === 0 && values.length === 1 ? values[0] : undefined;
      // A const in a group without a value repeats the previous expression (iota): opaque.
      declare(scope, text(nm), v && !(isConst && text(v) === 'iota') ? { kind: 'value', node: v, scope } : { kind: 'opaque' });
    });
  }

  function collect(node: SyntaxNode, scope: Scope) {
    for (let c = node.firstChild; c; c = c.nextSibling) {
      if (c.type.isError) errors++;
      switch (c.name) {
        case 'ImportSpec':
          declareImport(c);
          continue;
        case 'VarDecl':
        case 'ConstDecl': {
          const parts = kids(c);
          if (parts.some((p) => p.name === ':=')) declareSpec(parts, scope, false);
          collect(c, scope);
          continue;
        }
        case 'VarSpec':
        case 'ConstSpec':
          declareSpec(kids(c), scope, c.name === 'ConstSpec');
          collect(c, scope);
          continue;
        case 'RangeClause':
        case 'Parameter':
          for (const p of kids(c)) if (p.name === 'DefName') declare(scope, text(p), { kind: 'opaque' });
          collect(c, scope);
          continue;
        case 'Assignment':
        case 'IncDecStatement':
          for (const p of kids(c)) {
            if (p.name === '=' || p.name === 'UpdateOp') break;
            if (p.name === 'VariableName') reassigned.add(text(p));
          }
          collect(c, scope);
          continue;
        case 'FunctionDecl':
        case 'MethodDecl':
        case 'FunctionLiteral': {
          const def = kids(c).find((p) => p.name === 'DefName');
          if (def) declare(scope, text(def), { kind: 'opaque' });
          const inner = newScope(scope);
          scopeOf.set(key(c), inner);
          collect(c, inner);
          continue;
        }
        case 'TypeSpec': {
          const def = kids(c).find((p) => p.name === 'DefName');
          if (def) declare(scope, text(def), { kind: 'opaque' });
          continue;
        }
      }
      if (c.firstChild) collect(c, scope);
    }
  }
  collect(tree.topNode, root);

  // ---------------- evaluation ----------------
  function lookup(scope: Scope | undefined, name: string): Binding | undefined {
    for (let s = scope; s; s = s.parent) {
      const b = s.bindings.get(name);
      if (!b) continue;
      if (b.kind === 'api') return b;
      if ((s.counts.get(name) ?? 0) > 1 || reassigned.has(name)) return { kind: 'opaque' };
      return b;
    }
    return undefined;
  }

  const evaluating = new Set<number>();

  function evaluate(n: SyntaxNode | null | undefined, scope: Scope, depth = 0): Value {
    if (!n) return unknown('');
    const k = key(n);
    if (depth > MAX_DEPTH || evaluating.has(k)) return unknown(text(n));
    evaluating.add(k);
    try {
      return evalInner(n, scope, depth);
    } finally {
      evaluating.delete(k);
    }
  }

  function evalInner(n: SyntaxNode, scope: Scope, depth: number): Value {
    switch (n.name) {
      case 'String':
        return goString(text(n));
      case 'Number': {
        const t = text(n).replace(/_/g, '');
        const v = /^0x/i.test(t) ? parseInt(t.slice(2), 16) : /^0b/i.test(t) ? parseInt(t.slice(2), 2) : /^0o/i.test(t) ? parseInt(t.slice(2), 8) : Number(t);
        return Number.isFinite(v) ? { kind: 'number', value: v } : unknown(t);
      }
      case 'Bool':
        return { kind: 'bool', value: text(n) === 'true' };
      case 'Nil':
        return { kind: 'null' };
      case 'VariableName': {
        const name = text(n);
        const b = lookup(scope, name);
        if (b?.kind === 'api') return { kind: 'ref', api: b.api };
        if (b?.kind === 'value') return evaluate(b.node, b.scope, depth + 1);
        return unknown(name);
      }
      case 'SelectorExpr': {
        const parts = kids(n);
        const field = parts.find((p) => p.name === 'FieldName');
        if (!field) return unknown(text(n));
        // @lezer/go parses `a == pkg.F()` as `(a == pkg).F()`: the selector belongs to the right operand.
        const base = parts[0].name === 'BinaryExp' ? parts[0].lastChild : parts[0];
        const obj = evaluate(base, scope, depth + 1);
        if (obj.kind === 'ref') return { kind: 'ref', api: `${obj.api}.${text(field)}` };
        if (obj.kind === 'call') return { kind: 'ref', api: `${obj.api}().${text(field)}` };
        return unknown(text(n));
      }
      case 'CallExpr': {
        const parts = kids(n);
        // `new(pkg.T)` is a value of that type, like the literal `pkg.T{}`.
        if (parts[0]?.name === 'VariableName' && text(parts[0]) === 'new' && !lookup(scope, 'new')) {
          const type = argList(n, scope, depth)[0];
          return type?.kind === 'ref' ? { kind: 'call', api: type.api, args: [], kwargs: {} } : unknown(text(n));
        }
        const fn = evaluate(parts[0], scope, depth + 1);
        if (fn.kind !== 'ref') return unknown(text(n));
        return { kind: 'call', api: fn.api, args: argList(n, scope, depth), kwargs: {} };
      }
      // `bls.Sign[bls.KeyG1SigG2]`: explicit type arguments do not change which function is called.
      case 'ParameterizedExpr':
        return evaluate(kids(n)[0], scope, depth + 1);
      case 'TypedLiteral':
        return literal(n, scope, depth);
      case 'LiteralValue':
        return { kind: 'array', items: elements(n).map((e) => evaluate(e.value, scope, depth + 1)) };
      case 'UnaryExp': {
        const parts = kids(n);
        if (parts[0] && text(parts[0]) === '&') return evaluate(parts[1], scope, depth + 1);
        return unknown(text(n));
      }
      case 'ParenthesizedExpr':
        return evaluate(kids(n).find((p) => p.name !== '(' && p.name !== ')'), scope, depth + 1);
      case 'BinaryExp': {
        const parts = kids(n);
        const l = evaluate(parts[0], scope, depth + 1);
        const r = evaluate(parts[2], scope, depth + 1);
        const op = parts[1] ? text(parts[1]) : '';
        if (l.kind === 'string' && r.kind === 'string' && op === '+') return { kind: 'string', value: l.value + r.value };
        if (l.kind === 'number' && r.kind === 'number') {
          if (op === '*') return { kind: 'number', value: l.value * r.value };
          if (op === '+') return { kind: 'number', value: l.value + r.value };
          if (op === '<<') return { kind: 'number', value: l.value << r.value };
        }
        return unknown(text(n));
      }
      default:
        return unknown(text(n));
    }
  }

  function elements(lit: SyntaxNode): { key?: string; value?: SyntaxNode }[] {
    return kids(lit)
      .filter((p) => p.name === 'Element')
      .map((e) => {
        const parts = kids(e);
        const k = parts.find((p) => p.name === 'Key');
        const value = parts[parts.length - 1];
        return { key: k ? text(k).trim() : undefined, value: value?.name === 'Key' ? undefined : value };
      });
  }

  /** The type of a composite literal, as an API: `tls.Config` -> `crypto/tls.Config`. */
  function literalType(n: SyntaxNode, scope: Scope): string | undefined {
    const t = kids(n)[0];
    if (t?.name !== 'QualifiedType') return undefined;
    const parts = kids(t);
    const pkg = parts.find((p) => p.name === 'VariableName');
    const name = parts.find((p) => p.name === 'TypeName');
    if (!pkg || !name) return undefined;
    const b = lookup(scope, text(pkg));
    return b?.kind === 'api' ? `${b.api}.${text(name)}` : undefined;
  }

  function literal(n: SyntaxNode, scope: Scope, depth: number): Value {
    const lit = kids(n).find((p) => p.name === 'LiteralValue');
    if (!lit) return unknown(text(n));
    const els = elements(lit);
    const api = literalType(n, scope);
    if (api && els.every((e) => e.key)) {
      const kwargs: Record<string, Value> = {};
      for (const e of els) kwargs[e.key!] = evaluate(e.value, scope, depth + 1);
      return { kind: 'call', api, args: [], kwargs };
    }
    if (!els.some((e) => e.key)) return { kind: 'array', items: els.map((e) => evaluate(e.value, scope, depth + 1)) };
    return unknown(text(n));
  }

  function argList(n: SyntaxNode, scope: Scope, depth: number): Value[] {
    const list = kids(n).find((p) => p.name === 'Arguments');
    if (!list) return [];
    return kids(list).filter((p) => !['(', ')', ','].includes(p.name)).map((p) => (p.name === '...' ? unknown('...') : evaluate(p, scope, depth + 1)));
  }

  // ---------------- second pass: report ----------------
  const siteAt = new Map<number, CallSite>();

  function site(n: SyntaxNode, api: string, args: Value[], kwargs: Record<string, Value>, construct: boolean, inTest: boolean) {
    const a = pos(n.from);
    const b = pos(n.to);
    const s: CallSite = { api, args, kwargs, construct, line: a.line, column: a.column, endLine: b.line, endColumn: b.column, snippet: oneLine(text(n)), inTestBlock: inTest };
    calls.push(s);
    siteAt.set(key(n), s);
  }

  function originOf(n: SyntaxNode | undefined, scope: Scope): CallSite | undefined {
    if (n?.name === 'UnaryExp') n = kids(n)[1];
    if (n?.name !== 'VariableName') return undefined;
    const b = lookup(scope, text(n));
    if (b?.kind !== 'value') return undefined;
    let v: SyntaxNode | undefined = b.node;
    if (v.name === 'UnaryExp') v = kids(v)[1];
    return v ? siteAt.get(key(v)) : undefined;
  }

  function isTest(n: SyntaxNode): boolean {
    if (n.name !== 'FunctionDecl') return false;
    const def = kids(n).find((p) => p.name === 'DefName');
    return !!def && /^(Test|Benchmark|Fuzz)([A-Z_]|$)/.test(text(def));
  }

  function report(node: SyntaxNode, scope: Scope, inTest: boolean) {
    for (let c = node.firstChild; c; c = c.nextSibling) {
      const s = scopeOf.get(key(c)) ?? scope;
      const t = inTest || isTest(c);
      if (c.name === 'CallExpr') reportCall(c, s, t);
      else if (c.name === 'TypedLiteral') reportLiteral(c, s, t);
      else if (c.name === 'Assignment') reportAssign(c, s, t);
      report(c, s, t);
    }
  }

  /** A call given straight to a reported one, `rsa.EncryptOAEP(sha256.New(), ...)`: the outer rule reads it. */
  function argOfReported(n: SyntaxNode): boolean {
    const list = n.parent;
    const owner = list?.parent;
    return list?.name === 'Arguments' && !!owner && siteAt.has(key(owner));
  }

  function reportCall(n: SyntaxNode, scope: Scope, inTest: boolean) {
    if (argOfReported(n)) return;
    const parts = kids(n);
    const fn = parts[0];
    if (fn?.name === 'SelectorExpr') {
      const field = kids(fn).find((p) => p.name === 'FieldName');
      if (field && opts.followUps.has(text(field))) {
        const origin = originOf(kids(fn)[0], scope);
        if (origin) {
          origin.kwargs[`.${text(field)}`] = { kind: 'array', items: argList(n, scope, 0) };
          return;
        }
      }
    }
    const callee = evaluate(fn, scope, 0);
    if (callee.kind !== 'ref' || !opts.wanted(callee.api)) return;
    const args = argList(n, scope, 0);
    const absorbAs = opts.absorb[callee.api];
    if (absorbAs) {
      const list = kids(n).find((p) => p.name === 'Arguments');
      const first = list ? kids(list).find((p) => !['(', ')', ','].includes(p.name)) : undefined;
      const origin = originOf(first, scope);
      if (origin) {
        origin.kwargs['.mode'] = { kind: 'string', value: absorbAs };
        return;
      }
    }
    site(n, callee.api, args, {}, false, inTest);
  }

  function reportLiteral(n: SyntaxNode, scope: Scope, inTest: boolean) {
    const api = literalType(n, scope);
    if (!api || !opts.wanted(api)) return;
    const v = literal(n, scope, 0);
    site(n, api, [], v.kind === 'call' ? v.kwargs : {}, true, inTest);
  }

  function reportAssign(n: SyntaxNode, scope: Scope, inTest: boolean) {
    const parts = kids(n);
    const target = parts[0];
    if (target?.name !== 'SelectorExpr' || parts[1]?.name !== '=') return;
    const field = kids(target).find((p) => p.name === 'FieldName');
    if (!field || !opts.attributes.has(text(field))) return;
    const a = pos(n.from);
    const b = pos(n.to);
    assigns.push({ attribute: text(field), value: evaluate(parts[2], scope, 0), line: a.line, column: a.column, endLine: b.line, endColumn: b.column, snippet: oneLine(text(n)), inTestBlock: inTest });
  }

  report(tree.topNode, root, false);
  return { calls, assigns, imports, errors };
}

/** Decode a Go string literal enough for algorithm names: interpreted "..." and raw `...`. */
export function goString(raw: string): Value {
  if (/^`[\s\S]*`$/.test(raw)) return { kind: 'string', value: raw.slice(1, -1) };
  if (!/^"[\s\S]*"$/.test(raw)) return unknown(raw);
  const body = raw.slice(1, -1);
  if (/\\[xuU0-7]/.test(body)) return unknown(raw);
  return { kind: 'string', value: body.replace(/\\(["\\])/g, '$1').replace(/\\n/g, '\n').replace(/\\t/g, '\t') };
}
