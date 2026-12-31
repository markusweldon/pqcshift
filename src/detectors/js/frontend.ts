/**
 * JavaScript/TypeScript front-end. Parses with @babel/parser (pure JS; the scanned code is never
 * executed), builds lexical scopes, resolves imports (ESM, CommonJS require, destructuring,
 * aliases), propagates constants a bounded number of steps, and emits a CallSite for every call
 * whose callee resolves to an API the rule table knows.
 */
import { parse } from '@babel/parser';
import { oneLine, unknown, type CallSite, type Value } from '../ir';

// Babel nodes, loosely typed: the walker is generic and the evaluator checks `type` itself.
interface N {
  type: string;
  start?: number | null;
  end?: number | null;
  loc?: { start: { line: number; column: number }; end: { line: number; column: number } } | null;
  [k: string]: unknown;
}

type Binding = { kind: 'api'; api: string } | { kind: 'value'; node: N; scope: Scope } | { kind: 'member'; base: N; key: string; scope: Scope } | { kind: 'opaque' };

interface Scope {
  parent?: Scope;
  bindings: Map<string, Binding>;
}

export interface JsFrontendOptions {
  typescript: boolean;
  jsx: boolean;
  /** Callee APIs to report (exact match). */
  wanted: (api: string) => boolean;
  /** Classes whose methods return the same instance (builder pattern), e.g. jose.SignJWT. */
  fluent: ReadonlySet<string>;
}

export interface JsFrontendResult {
  calls: CallSite[];
  /** Modules imported or required, normalized (node:crypto -> crypto). */
  imports: Set<string>;
}

const MAX_DEPTH = 8;
const SKIP_KEYS = new Set(['loc', 'start', 'end', 'extra', 'leadingComments', 'trailingComments', 'innerComments', 'range', 'type', 'typeAnnotation', 'returnType', 'typeParameters', 'typeArguments', 'superTypeParameters', 'decorators']);
const FUNCTION_TYPES = new Set(['FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression', 'ObjectMethod', 'ClassMethod', 'ClassPrivateMethod']);
const TEST_CALLS = new Set(['describe', 'it', 'test', 'beforeAll', 'beforeEach', 'afterAll', 'afterEach', 'suite', 'context']);

/** crypto-js ships one module per algorithm; map the module to the export it defaults to. */
const CRYPTOJS_SUBMODULES: Record<string, string> = {
  md5: 'MD5', sha1: 'SHA1', sha224: 'SHA224', sha256: 'SHA256', sha384: 'SHA384', sha512: 'SHA512', sha3: 'SHA3', ripemd160: 'RIPEMD160',
  'hmac-md5': 'HmacMD5', 'hmac-sha1': 'HmacSHA1', 'hmac-sha256': 'HmacSHA256', 'hmac-sha512': 'HmacSHA512',
  aes: 'AES', tripledes: 'TripleDES', rc4: 'RC4', rabbit: 'Rabbit', pbkdf2: 'PBKDF2',
};

/** Module specifier to the api prefix the rules use. */
export function normalizeModule(spec: string): string {
  let s = spec.replace(/^node:/, '').replace(/\.(m|c)?js$/, '');
  if (s === 'crypto-js' || s.startsWith('crypto-js/')) {
    const sub = s.slice('crypto-js/'.length);
    return sub && CRYPTOJS_SUBMODULES[sub] ? `crypto-js.${CRYPTOJS_SUBMODULES[sub]}` : 'crypto-js';
  }
  const noble = /^(@noble\/[^/]+|@chainsafe\/bls)\/.+$/.exec(s);
  if (noble) s = noble[1];
  return s;
}

/** Canonical forms, so Web Crypto is one api whichever way the code reaches it. */
export function canonicalApi(api: string): string {
  return api
    .replace(/^(?:global|globalThis|window|self)\.crypto(?=\.|$)/, 'webcrypto')
    .replace(/^crypto\.webcrypto(?=\.|$)/, 'webcrypto')
    .replace(/^crypto\.subtle(?=\.|$)/, 'webcrypto.subtle')
    .replace(/^(?:global|globalThis|window|self)\.(?=[a-z])/, '');
}

const GLOBAL_REFS: Record<string, string> = { crypto: 'webcrypto', window: 'global', globalThis: 'global', self: 'global', global: 'global' };

export function parseJs(source: string, opts: Pick<JsFrontendOptions, 'typescript' | 'jsx'>): N {
  const plugins: unknown[] = [];
  if (opts.typescript) plugins.push('typescript');
  if (opts.jsx) plugins.push('jsx');
  plugins.push('decorators');
  return parse(source, {
    sourceType: 'unambiguous',
    errorRecovery: true,
    allowReturnOutsideFunction: true,
    allowUndeclaredExports: true,
    plugins: plugins as never,
  }) as unknown as N;
}

export function analyzeJs(source: string, opts: JsFrontendOptions): JsFrontendResult {
  const ast = parseJs(source, opts);
  const program = (ast as { program?: N }).program ?? ast;
  const calls: CallSite[] = [];
  const imports = new Set<string>();
  const text = (n: N) => source.slice(n.start ?? 0, n.end ?? 0);

  // ---------------- declarations ----------------
  function declarePattern(scope: Scope, pattern: N | null | undefined, init: N | null | undefined, initScope: Scope, constLike: boolean): void {
    if (!pattern) return;
    if (pattern.type === 'Identifier') {
      const name = pattern.name as string;
      if (init && (constLike || isRequireLike(init))) scope.bindings.set(name, { kind: 'value', node: init, scope: initScope });
      else scope.bindings.set(name, { kind: 'opaque' });
      return;
    }
    if (pattern.type === 'ObjectPattern') {
      for (const p of (pattern.properties as N[]) ?? []) {
        if (p.type === 'RestElement') {
          declarePattern(scope, p.argument as N, undefined, initScope, false);
          continue;
        }
        const key = propKey(p);
        const value = p.value as N;
        const target = value?.type === 'AssignmentPattern' ? (value.left as N) : value;
        if (key && init && target?.type === 'Identifier' && (constLike || isRequireLike(init))) scope.bindings.set(target.name as string, { kind: 'member', base: init, key, scope: initScope });
        else declarePattern(scope, target, undefined, initScope, false);
      }
      return;
    }
    if (pattern.type === 'ArrayPattern') {
      for (const el of (pattern.elements as (N | null)[]) ?? []) declarePattern(scope, el, undefined, initScope, false);
      return;
    }
    if (pattern.type === 'AssignmentPattern') return declarePattern(scope, pattern.left as N, undefined, initScope, false);
    if (pattern.type === 'RestElement') return declarePattern(scope, pattern.argument as N, undefined, initScope, false);
    if (pattern.type === 'TSParameterProperty') return declarePattern(scope, pattern.parameter as N, undefined, initScope, false);
  }

  function isRequireLike(n: N): boolean {
    let cur: N | undefined = n;
    while (cur && (cur.type === 'MemberExpression' || cur.type === 'AwaitExpression')) cur = (cur.object ?? cur.argument) as N;
    return !!cur && ((cur.type === 'CallExpression' && (cur.callee as N)?.type === 'Identifier' && (cur.callee as N).name === 'require') || cur.type === 'ImportExpression' || (cur.type === 'CallExpression' && (cur.callee as N)?.type === 'Import'));
  }

  /** Hoist the declarations made directly in a block (and `var`s and functions for function scopes). */
  function hoist(scope: Scope, body: N[], functionScope: boolean): void {
    for (const st of body) {
      switch (st.type) {
        case 'ImportDeclaration': {
          const src = (st.source as N).value as string;
          const mod = normalizeModule(src);
          imports.add(mod);
          for (const sp of (st.specifiers as N[]) ?? []) {
            const local = (sp.local as N).name as string;
            if (sp.type === 'ImportDefaultSpecifier' || sp.type === 'ImportNamespaceSpecifier') scope.bindings.set(local, { kind: 'api', api: mod });
            else {
              const imported = sp.imported as N;
              const name = (imported.type === 'StringLiteral' ? imported.value : imported.name) as string;
              scope.bindings.set(local, { kind: 'api', api: name === 'default' ? mod : `${mod}.${name}` });
            }
          }
          break;
        }
        case 'VariableDeclaration':
          if (st.kind !== 'var' || functionScope) declareVars(scope, st);
          break;
        case 'FunctionDeclaration':
        case 'ClassDeclaration':
        case 'TSEnumDeclaration':
          if (st.id) scope.bindings.set((st.id as N).name as string, { kind: 'opaque' });
          break;
        case 'ExportNamedDeclaration':
        case 'ExportDefaultDeclaration':
          if (st.declaration) hoist(scope, [st.declaration as N], functionScope);
          break;
      }
    }
    if (functionScope) collectVars(scope, body);
  }

  function declareVars(scope: Scope, decl: N): void {
    const constLike = decl.kind === 'const' || decl.kind === 'using' || decl.kind === 'await using';
    for (const d of (decl.declarations as N[]) ?? []) declarePattern(scope, d.id as N, d.init as N | null, scope, constLike);
  }

  /** `var` declarations anywhere in a function body, not crossing nested functions. */
  function collectVars(scope: Scope, nodes: N[]): void {
    const visit = (n: N): void => {
      if (!n || typeof n !== 'object' || FUNCTION_TYPES.has(n.type)) return;
      if (n.type === 'VariableDeclaration' && n.kind === 'var') declareVars(scope, n);
      for (const k of Object.keys(n)) {
        if (SKIP_KEYS.has(k)) continue;
        const v = n[k];
        if (Array.isArray(v)) for (const c of v) c && typeof c === 'object' && 'type' in c && visit(c as N);
        else if (v && typeof v === 'object' && 'type' in (v as object)) visit(v as N);
      }
    };
    for (const n of nodes) if (n.type !== 'VariableDeclaration') visit(n);
  }

  // ---------------- evaluation ----------------
  function lookup(scope: Scope | undefined, name: string): { b: Binding; } | undefined {
    for (let s = scope; s; s = s.parent) {
      const b = s.bindings.get(name);
      if (b) return { b };
    }
    return undefined;
  }

  const evaluating = new Set<N>();

  function evaluate(n: N | null | undefined, scope: Scope, depth = 0): Value {
    if (!n) return { kind: 'unknown', text: '' };
    if (depth > MAX_DEPTH || evaluating.has(n)) return unknown(text(n));
    evaluating.add(n);
    try {
      return evalInner(n, scope, depth);
    } finally {
      evaluating.delete(n);
    }
  }

  function evalInner(n: N, scope: Scope, depth: number): Value {
    switch (n.type) {
      case 'StringLiteral':
        return { kind: 'string', value: n.value as string };
      case 'NumericLiteral':
        return { kind: 'number', value: n.value as number };
      case 'BooleanLiteral':
        return { kind: 'bool', value: n.value as boolean };
      case 'NullLiteral':
        return { kind: 'null' };
      case 'TemplateLiteral': {
        const quasis = n.quasis as N[];
        const exprs = n.expressions as N[];
        let out = '';
        for (let i = 0; i < quasis.length; i++) {
          out += ((quasis[i].value as { cooked?: string }).cooked ?? '') as string;
          if (i < exprs.length) {
            const v = evaluate(exprs[i], scope, depth + 1);
            if (v.kind === 'string' || v.kind === 'number') out += String(v.value);
            else return unknown(text(n));
          }
        }
        return { kind: 'string', value: out };
      }
      case 'BinaryExpression': {
        const l = evaluate(n.left as N, scope, depth + 1);
        const r = evaluate(n.right as N, scope, depth + 1);
        if (n.operator === '+' && (l.kind === 'string' || r.kind === 'string') && (l.kind === 'string' || l.kind === 'number') && (r.kind === 'string' || r.kind === 'number')) return { kind: 'string', value: String(l.value) + String(r.value) };
        if (l.kind === 'number' && r.kind === 'number') {
          switch (n.operator) {
            case '+': return { kind: 'number', value: l.value + r.value };
            case '*': return { kind: 'number', value: l.value * r.value };
            case '-': return { kind: 'number', value: l.value - r.value };
            case '**': return { kind: 'number', value: l.value ** r.value };
            case '<<': return { kind: 'number', value: l.value << r.value };
          }
        }
        return unknown(text(n));
      }
      case 'Identifier': {
        const name = n.name as string;
        const found = lookup(scope, name);
        if (!found) return GLOBAL_REFS[name] ? { kind: 'ref', api: GLOBAL_REFS[name] } : name === 'require' ? { kind: 'ref', api: 'require' } : unknown(name);
        const b = found.b;
        if (b.kind === 'api') return { kind: 'ref', api: canonicalApi(b.api) };
        if (b.kind === 'value') return evaluate(b.node, b.scope, depth + 1);
        if (b.kind === 'member') return member(evaluate(b.base, b.scope, depth + 1), b.key, name);
        return unknown(name);
      }
      case 'MemberExpression':
      case 'OptionalMemberExpression': {
        const key = memberKey(n, scope, depth);
        if (key === undefined) return unknown(text(n));
        return member(evaluate(n.object as N, scope, depth + 1), key, text(n));
      }
      case 'CallExpression':
      case 'OptionalCallExpression':
      case 'NewExpression': {
        const callee = n.callee as N;
        if (callee.type === 'Import') return moduleRef(n);
        if (callee.type === 'Identifier' && callee.name === 'require' && !lookup(scope, 'require')) return moduleRef(n);
        const api = calleeApi(n, scope, depth);
        if (!api) return unknown(text(n));
        return { kind: 'call', api, args: argValues(n, scope, depth), kwargs: {} };
      }
      case 'ImportExpression':
        return moduleRef(n);
      case 'ObjectExpression': {
        const props: Record<string, Value> = {};
        let spread = false;
        for (const p of (n.properties as N[]) ?? []) {
          if (p.type === 'SpreadElement') {
            const v = evaluate(p.argument as N, scope, depth + 1);
            if (v.kind === 'object') Object.assign(props, v.props);
            else spread = true;
            continue;
          }
          if (p.type !== 'ObjectProperty') continue;
          const key = p.computed ? str(evaluate(p.key as N, scope, depth + 1)) : propKey(p);
          if (key === undefined) {
            spread = true;
            continue;
          }
          props[key] = evaluate(p.value as N, scope, depth + 1);
        }
        return { kind: 'object', props, spread };
      }
      case 'ArrayExpression':
        return { kind: 'array', items: ((n.elements as (N | null)[]) ?? []).map((e) => (e && e.type !== 'SpreadElement' ? evaluate(e, scope, depth + 1) : unknown('...'))) };
      case 'TSAsExpression':
      case 'TSSatisfiesExpression':
      case 'TSNonNullExpression':
      case 'TSTypeAssertion':
      case 'TSInstantiationExpression':
      case 'ParenthesizedExpression':
        return evaluate(n.expression as N, scope, depth + 1);
      case 'AwaitExpression':
        return evaluate(n.argument as N, scope, depth + 1);
      case 'UnaryExpression':
        if (n.operator === '-' ) {
          const v = evaluate(n.argument as N, scope, depth + 1);
          if (v.kind === 'number') return { kind: 'number', value: -v.value };
        }
        return unknown(text(n));
      default:
        return unknown(text(n));
    }
  }

  function moduleRef(call: N): Value {
    const arg = ((call.arguments as N[]) ?? [])[0] ?? (call.source as N);
    if (arg?.type === 'StringLiteral') {
      const mod = normalizeModule(arg.value as string);
      imports.add(mod);
      return { kind: 'ref', api: mod };
    }
    return unknown(text(call));
  }

  function str(v: Value): string | undefined {
    return v.kind === 'string' ? v.value : v.kind === 'number' ? String(v.value) : undefined;
  }

  function memberKey(n: N, scope: Scope, depth: number): string | undefined {
    const prop = n.property as N;
    if (!n.computed) return prop.type === 'Identifier' || prop.type === 'PrivateName' ? ((prop.name ?? (prop.id as N)?.name) as string) : undefined;
    return str(evaluate(prop, scope, depth + 1));
  }

  /** Instance api for a call value: methods on fluent builders return the builder. */
  function instanceApi(v: Value): string | undefined {
    if (v.kind !== 'call') return undefined;
    const m = /^(.*)\(\)\.[^.()]+$/.exec(v.api);
    if (m && opts.fluent.has(m[1])) return m[1];
    return v.api;
  }

  function member(obj: Value, key: string, fallback: string): Value {
    if (obj.kind === 'ref') return { kind: 'ref', api: canonicalApi(`${obj.api}.${key}`) };
    if (obj.kind === 'call') {
      const inst = instanceApi(obj);
      return inst ? { kind: 'ref', api: `${inst}().${key}` } : unknown(fallback);
    }
    if (obj.kind === 'object') return obj.props[key] ?? unknown(fallback);
    return unknown(fallback);
  }

  function calleeApi(call: N, scope: Scope, depth: number): string | undefined {
    const v = evaluate(call.callee as N, scope, depth + 1);
    return v.kind === 'ref' ? v.api : undefined;
  }

  function argValues(call: N, scope: Scope, depth: number): Value[] {
    return ((call.arguments as N[]) ?? []).map((a) => (a.type === 'SpreadElement' ? unknown(text(a)) : evaluate(a, scope, depth + 1)));
  }

  // ---------------- traversal ----------------
  function newScope(parent: Scope | undefined): Scope {
    return { parent, bindings: new Map() };
  }

  const root = newScope(undefined);
  hoist(root, (program.body as N[]) ?? [], true);

  function walk(n: N, scope: Scope, inTest: boolean): void {
    let s = scope;
    if (FUNCTION_TYPES.has(n.type)) {
      s = newScope(scope);
      for (const p of (n.params as N[]) ?? []) declarePattern(s, p, undefined, s, false);
      if (n.type === 'FunctionExpression' && n.id) s.bindings.set((n.id as N).name as string, { kind: 'opaque' });
      const body = n.body as N;
      if (body?.type === 'BlockStatement') hoist(s, (body.body as N[]) ?? [], true);
    } else if (n.type === 'BlockStatement' || n.type === 'StaticBlock') {
      s = newScope(scope);
      hoist(s, (n.body as N[]) ?? [], false);
    } else if (n.type === 'ForStatement' || n.type === 'ForInStatement' || n.type === 'ForOfStatement') {
      s = newScope(scope);
      const init = (n.init ?? n.left) as N | undefined;
      if (init?.type === 'VariableDeclaration') declareVars(s, init);
    } else if (n.type === 'CatchClause') {
      s = newScope(scope);
      if (n.param) declarePattern(s, n.param as N, undefined, s, false);
    } else if (n.type === 'ClassDeclaration' || n.type === 'ClassExpression') {
      s = newScope(scope);
    }

    let childInTest = inTest;
    if (n.type === 'CallExpression' || n.type === 'NewExpression' || n.type === 'OptionalCallExpression') {
      const callee = n.callee as N;
      if (callee.type === 'Identifier' && TEST_CALLS.has(callee.name as string)) childInTest = true;
      if (callee.type === 'MemberExpression' && (callee.object as N).type === 'Identifier' && TEST_CALLS.has((callee.object as N).name as string)) childInTest = true;
      report(n, s, inTest);
    }

    for (const k of Object.keys(n)) {
      if (SKIP_KEYS.has(k)) continue;
      const v = n[k];
      if (Array.isArray(v)) {
        for (const c of v) if (c && typeof c === 'object' && 'type' in c) walk(c as N, s, childInTest);
      } else if (v && typeof v === 'object' && 'type' in (v as object)) walk(v as N, s, childInTest);
    }
  }

  function report(call: N, scope: Scope, inTest: boolean): void {
    const callee = call.callee as N;
    if (callee.type === 'Import' || (callee.type === 'Identifier' && callee.name === 'require')) {
      moduleRef(call);
      return;
    }
    const api = calleeApi(call, scope, 0);
    if (!api || !opts.wanted(api)) return;
    const loc = call.loc!;
    calls.push({
      api,
      args: argValues(call, scope, 0),
      kwargs: {},
      construct: call.type === 'NewExpression',
      line: loc.start.line,
      column: loc.start.column + 1,
      endLine: loc.end.line,
      endColumn: loc.end.column + 1,
      snippet: oneLine(text(call)),
      inTestBlock: inTest,
    });
  }

  for (const st of (program.body as N[]) ?? []) walk(st, root, false);
  return { calls, imports };
}

function propKey(p: N): string | undefined {
  const k = p.key as N;
  if (!k || p.computed) return undefined;
  if (k.type === 'Identifier') return k.name as string;
  if (k.type === 'StringLiteral') return k.value as string;
  if (k.type === 'NumericLiteral') return String(k.value);
  return undefined;
}
