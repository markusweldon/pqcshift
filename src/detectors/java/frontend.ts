/**
 * Java front-end. Parses with @lezer/java (pure JS, error-tolerant; the scanned code is never
 * compiled or run), resolves single-type, on-demand (`.*`) and static imports, follows fields and
 * locals assigned exactly once to a constant, and emits CallSites for method calls and `new`.
 *
 * Follow-up calls: `KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); g.initialize(2048);`
 * reports one CallSite, for getInstance, with the later `initialize` arguments attached as the
 * kwarg `.initialize`. One key generation is one finding.
 */
import { parser } from '@lezer/java';
import type { SyntaxNode } from '@lezer/common';
import { oneLine, unknown, type CallSite, type Value } from '../ir';

type Binding = { kind: 'api'; api: string } | { kind: 'value'; node: SyntaxNode; scope: Scope } | { kind: 'opaque' };

interface Scope {
  parent?: Scope;
  bindings: Map<string, Binding>;
  counts: Map<string, number>;
}

export interface JavaFrontendOptions {
  wanted: (api: string) => boolean;
  /** True if some rule's API starts with this class name: used to resolve on-demand imports. */
  knownClass: (api: string) => boolean;
  /** Method names reported even when the receiver cannot be resolved (api `?.name`). */
  wildcardMethods: ReadonlySet<string>;
  /** Methods whose arguments are attached to the reported call that created their receiver. */
  followUps: ReadonlySet<string>;
}

export interface JavaFrontendResult {
  calls: CallSite[];
  imports: Set<string>;
  errors: number;
}

const MAX_DEPTH = 8;
const SCOPE_NODES = new Set(['MethodDeclaration', 'ConstructorDeclaration', 'LambdaExpression', 'StaticInitializer', 'CompactConstructorDeclaration']);
const TYPE_NODES = new Set(['ClassDeclaration', 'InterfaceDeclaration', 'EnumDeclaration', 'RecordDeclaration']);

export function analyzeJava(source: string, opts: JavaFrontendOptions): JavaFrontendResult {
  const tree = parser.parse(source);
  const calls: CallSite[] = [];
  const imports = new Set<string>();
  const onDemand: string[] = [];
  const staticOnDemand: string[] = [];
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
  const dotted = (n: SyntaxNode) => text(n).replace(/\s+/g, '');

  // ---------------- scopes and declarations ----------------
  const newScope = (parent?: Scope): Scope => ({ parent, bindings: new Map(), counts: new Map() });
  const scopeOf = new Map<number, Scope>();
  const root = newScope();
  /** Names assigned with `=` after their declaration, anywhere in the file: never constant. */
  const reassigned = new Set<string>();

  function declare(scope: Scope, name: string, b: Binding) {
    scope.counts.set(name, (scope.counts.get(name) ?? 0) + 1);
    scope.bindings.set(name, b);
  }

  function declareImport(n: SyntaxNode) {
    const parts = kids(n);
    const isStatic = parts.some((p) => p.name === 'static');
    const id = parts.find((p) => p.name === 'ScopedIdentifier' || p.name === 'Identifier');
    if (!id) return;
    const name = dotted(id);
    const star = parts.some((p) => p.name === 'Asterisk');
    if (star) {
      (isStatic ? staticOnDemand : onDemand).push(name);
      imports.add(name);
      return;
    }
    imports.add(isStatic ? name.slice(0, name.lastIndexOf('.')) : name);
    const local = name.slice(name.lastIndexOf('.') + 1);
    root.bindings.set(local, { kind: 'api', api: name });
  }

  function declarators(n: SyntaxNode, scope: Scope) {
    for (const d of kids(n)) {
      if (d.name !== 'VariableDeclarator') continue;
      const parts = kids(d);
      const def = parts.find((p) => p.name === 'Definition');
      if (!def) continue;
      const op = parts.findIndex((p) => p.name === 'AssignOp');
      const init = op >= 0 ? parts[op + 1] : undefined;
      declare(scope, text(def), init ? { kind: 'value', node: init, scope } : { kind: 'opaque' });
    }
  }

  function collect(node: SyntaxNode, scope: Scope) {
    for (let c = node.firstChild; c; c = c.nextSibling) {
      if (c.type.isError) errors++;
      switch (c.name) {
        case 'ImportDeclaration':
          declareImport(c);
          continue;
        case 'FieldDeclaration':
        case 'ConstantDeclaration':
        case 'LocalVariableDeclaration':
          declarators(c, scope);
          collect(c, scope);
          continue;
        case 'FormalParameter':
        case 'SpreadParameter':
        case 'CatchFormalParameter':
        case 'InferredParameters': {
          for (const p of kids(c)) if (p.name === 'Definition') declare(scope, text(p), { kind: 'opaque' });
          continue;
        }
        case 'EnhancedForStatement':
        case 'Resource': {
          // for (X x : xs) and try (X x = ...): opaque, they hold each element or a closeable.
          const spec = c.name === 'Resource' ? c : kids(c).find((p) => p.name === 'ForSpec');
          if (spec) for (const p of kids(spec)) if (p.name === 'Definition') declare(scope, text(p), { kind: 'opaque' });
          collect(c, scope);
          continue;
        }
        case 'AssignmentExpression': {
          const target = c.firstChild;
          if (target?.name === 'Identifier') reassigned.add(text(target));
          if (target?.name === 'FieldAccess' && target.firstChild?.name === 'this') reassigned.add(text(target.lastChild!));
          collect(c, scope);
          continue;
        }
        case 'UpdateExpression': {
          for (const p of kids(c)) if (p.name === 'Identifier') reassigned.add(text(p));
          continue;
        }
      }
      if (SCOPE_NODES.has(c.name) || TYPE_NODES.has(c.name)) {
        // Fields of a class are visible in its methods; locals of a method are not visible outside it.
        if (TYPE_NODES.has(c.name)) {
          const def = kids(c).find((p) => p.name === 'Definition');
          if (def) declare(scope, text(def), { kind: 'opaque' });
        }
        const inner = newScope(scope);
        scopeOf.set(c.from, inner);
        collect(c, inner);
        continue;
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

  /** A simple type name: imported, on demand from an imported package, or undeclared. */
  function typeApi(name: string, scope: Scope): string | undefined {
    const b = lookup(scope, name);
    if (b?.kind === 'api') return b.api;
    if (b) return undefined;
    for (const pkg of [...onDemand, 'java.lang']) if (opts.knownClass(`${pkg}.${name}`)) return `${pkg}.${name}`;
    return undefined;
  }

  const evaluating = new Set<number>();

  function evaluate(n: SyntaxNode | null | undefined, scope: Scope, depth = 0): Value {
    if (!n) return unknown('');
    const key = n.from * 1e6 + n.to;
    if (depth > MAX_DEPTH || evaluating.has(key)) return unknown(text(n));
    evaluating.add(key);
    try {
      return evalInner(n, scope, depth);
    } finally {
      evaluating.delete(key);
    }
  }

  function evalInner(n: SyntaxNode, scope: Scope, depth: number): Value {
    switch (n.name) {
      case 'StringLiteral':
        return javaString(text(n));
      case 'IntegerLiteral': {
        const t = text(n).replace(/[_lL]/g, '');
        const v = /^0x/i.test(t) ? parseInt(t.slice(2), 16) : /^0b/i.test(t) ? parseInt(t.slice(2), 2) : Number(t);
        return Number.isFinite(v) ? { kind: 'number', value: v } : unknown(t);
      }
      case 'BooleanLiteral':
        return { kind: 'bool', value: text(n) === 'true' };
      case 'null':
        return { kind: 'null' };
      case 'Identifier': {
        const name = text(n);
        const b = lookup(scope, name);
        if (b?.kind === 'api') return { kind: 'ref', api: b.api };
        if (b?.kind === 'value') return evaluate(b.node, b.scope, depth + 1);
        if (b) return unknown(name);
        const t = typeApi(name, scope);
        if (t) return { kind: 'ref', api: t };
        for (const cls of staticOnDemand) if (opts.knownClass(`${cls}.${name}`)) return { kind: 'ref', api: `${cls}.${name}` };
        // An undeclared lower-case name at the start of a dotted chain is a package: java.security...
        return /^[a-z]/.test(name) ? { kind: 'ref', api: name } : unknown(name);
      }
      case 'FieldAccess': {
        const parts = kids(n);
        const field = parts[parts.length - 1];
        if (parts[0].name === 'this' && field?.name === 'Identifier') return evaluate(field, scope, depth + 1);
        const obj = evaluate(parts[0], scope, depth + 1);
        if (obj.kind === 'ref') return { kind: 'ref', api: `${obj.api}.${text(field)}` };
        if (obj.kind === 'call') return { kind: 'ref', api: `${obj.api}().${text(field)}` };
        return unknown(text(n));
      }
      case 'MethodInvocation': {
        const api = callee(n, scope, depth);
        if (!api) return unknown(text(n));
        return { kind: 'call', api, args: argList(n, scope, depth), kwargs: {} };
      }
      case 'ObjectCreationExpression': {
        const api = createdType(n, scope);
        if (!api) return unknown(text(n));
        return { kind: 'call', api, args: argList(n, scope, depth), kwargs: {} };
      }
      case 'ArrayCreationExpression':
        return evaluate(kids(n).find((p) => p.name === 'ArrayInitializer'), scope, depth + 1);
      case 'ArrayInitializer':
        return { kind: 'array', items: kids(n).filter((p) => !['{', '}', ','].includes(p.name)).map((p) => evaluate(p, scope, depth + 1)) };
      case 'ParenthesizedExpression':
        return evaluate(kids(n).find((p) => p.name !== '(' && p.name !== ')'), scope, depth + 1);
      case 'CastExpression':
        return evaluate(n.lastChild, scope, depth + 1);
      case 'BinaryExpression': {
        const parts = kids(n);
        const l = evaluate(parts[0], scope, depth + 1);
        const r = evaluate(parts[2], scope, depth + 1);
        const op = parts[1] ? text(parts[1]) : '';
        if (op === '+' && (l.kind === 'string' || r.kind === 'string')) {
          const ls = l.kind === 'string' ? l.value : l.kind === 'number' ? String(l.value) : undefined;
          const rs = r.kind === 'string' ? r.value : r.kind === 'number' ? String(r.value) : undefined;
          if (ls !== undefined && rs !== undefined) return { kind: 'string', value: ls + rs };
        }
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

  /** The type named by `new T(...)`, `new a.b.T(...)` or `new T<>(...)`. */
  function createdType(n: SyntaxNode, scope: Scope): string | undefined {
    let t = kids(n).find((p) => p.name === 'TypeName' || p.name === 'ScopedTypeName' || p.name === 'GenericType');
    if (t?.name === 'GenericType') t = kids(t).find((p) => p.name === 'TypeName' || p.name === 'ScopedTypeName');
    if (!t) return undefined;
    if (t.name === 'ScopedTypeName') return dotted(t);
    return typeApi(text(t), scope);
  }

  /** The API of a method call: `X.m`, `a.b.X.m`, `x.m` (x bound to a call), a static import, or `?.m`. */
  function callee(n: SyntaxNode, scope: Scope, depth: number): string | undefined {
    const parts = kids(n);
    const nameNode = parts.find((p) => p.name === 'MethodName');
    if (!nameNode) return undefined;
    const name = text(nameNode);
    const dot = parts.findIndex((p) => p.name === '.');
    if (dot < 0) {
      const b = lookup(scope, name);
      if (b?.kind === 'api') return b.api;
      for (const cls of staticOnDemand) if (opts.knownClass(`${cls}.${name}`)) return `${cls}.${name}`;
      return undefined;
    }
    const recv = evaluate(parts[0], scope, depth + 1);
    if (recv.kind === 'ref') return `${recv.api}.${name}`;
    if (recv.kind === 'call') return `${recv.api}().${name}`;
    return undefined;
  }

  function argList(n: SyntaxNode, scope: Scope, depth: number): Value[] {
    const list = kids(n).find((p) => p.name === 'ArgumentList');
    if (!list) return [];
    return kids(list).filter((p) => !['(', ')', ','].includes(p.name)).map((p) => evaluate(p, scope, depth + 1));
  }

  // ---------------- second pass: report ----------------
  const siteAt = new Map<number, CallSite>();

  function isTest(n: SyntaxNode): boolean {
    if (n.name === 'MethodDeclaration') {
      const mods = kids(n).find((p) => p.name === 'Modifiers');
      return !!mods && kids(mods).some((m) => (m.name === 'MarkerAnnotation' || m.name === 'Annotation') && /^@\s*(org\.junit\.(jupiter\.api\.)?)?(Test|ParameterizedTest|RepeatedTest|TestFactory)$/.test(text(m).replace(/\(.*$/s, '')));
    }
    if (TYPE_NODES.has(n.name)) {
      const def = kids(n).find((p) => p.name === 'Definition');
      return !!def && /(^Test|Tests?$|IT$)/.test(text(def));
    }
    return false;
  }

  function report(node: SyntaxNode, scope: Scope, inTest: boolean) {
    for (let c = node.firstChild; c; c = c.nextSibling) {
      const s = scopeOf.get(c.from) ?? scope;
      const t = inTest || isTest(c);
      if (c.name === 'MethodInvocation') reportCall(c, s, t);
      else if (c.name === 'ObjectCreationExpression') reportNew(c, s, t);
      report(c, s, t);
    }
  }

  function site(n: SyntaxNode, api: string, args: Value[], construct: boolean, inTest: boolean): CallSite {
    const a = pos(n.from);
    const b = pos(n.to);
    const s: CallSite = { api, args, kwargs: {}, construct, line: a.line, column: a.column, endLine: b.line, endColumn: b.column, snippet: oneLine(text(n)), inTestBlock: inTest };
    calls.push(s);
    siteAt.set(n.from * 1e6 + n.to, s);
    return s;
  }

  /** The reported call that created this receiver, if the receiver is a name bound to one. */
  function originOf(recv: SyntaxNode | undefined, scope: Scope): CallSite | undefined {
    if (recv?.name !== 'Identifier') return undefined;
    const b = lookup(scope, text(recv));
    if (b?.kind !== 'value') return undefined;
    return siteAt.get(b.node.from * 1e6 + b.node.to);
  }

  /**
   * A constructor or call given straight to a reported one, such as `new HMac(new SHA256Digest())`
   * or `new OAEPEncoding(new RSAEngine())`: the outer rule reads it, so it is one finding.
   */
  function argOfReported(n: SyntaxNode): boolean {
    const list = n.parent;
    const owner = list?.parent;
    return list?.name === 'ArgumentList' && !!owner && siteAt.has(owner.from * 1e6 + owner.to);
  }

  function reportCall(n: SyntaxNode, scope: Scope, inTest: boolean) {
    if (argOfReported(n)) return;
    const parts = kids(n);
    const nameNode = parts.find((p) => p.name === 'MethodName');
    if (!nameNode) return;
    const name = text(nameNode);
    const hasRecv = parts.some((p) => p.name === '.');
    if (hasRecv && opts.followUps.has(name)) {
      const origin = originOf(parts[0], scope);
      if (origin) {
        origin.kwargs[`.${name}`] = { kind: 'array', items: argList(n, scope, 0) };
        return;
      }
    }
    let api = callee(n, scope, 0);
    if ((!api || !opts.wanted(api)) && hasRecv && opts.wildcardMethods.has(name)) api = `?.${name}`;
    if (!api || !opts.wanted(api)) return;
    site(n, api, argList(n, scope, 0), false, inTest);
  }

  function reportNew(n: SyntaxNode, scope: Scope, inTest: boolean) {
    if (argOfReported(n)) return;
    const api = createdType(n, scope);
    if (!api || !opts.wanted(api)) return;
    site(n, api, argList(n, scope, 0), true, inTest);
  }

  report(tree.topNode, root, false);
  return { calls, imports, errors };
}

/** Decode a Java string literal enough for algorithm names. */
export function javaString(raw: string): Value {
  if (!/^"[\s\S]*"$/.test(raw)) return unknown(raw);
  const body = raw.slice(1, -1);
  if (/\\u/.test(body)) return unknown(raw);
  return { kind: 'string', value: body.replace(/\\(["'\\])/g, '$1').replace(/\\n/g, '\n').replace(/\\t/g, '\t') };
}
