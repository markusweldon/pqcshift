/**
 * Python front-end. Parses with @lezer/python (pure JS, error-tolerant; the scanned code is never
 * executed), resolves `import` / `from ... import ... as ...`, follows module- and function-level
 * names assigned exactly once to a constant, and emits CallSites and attribute AssignSites.
 */
import { parser } from '@lezer/python';
import type { SyntaxNode } from '@lezer/common';
import { oneLine, unknown, type AssignSite, type CallSite, type Value } from '../ir';

type Binding = { kind: 'api'; api: string } | { kind: 'value'; node: SyntaxNode; scope: PyScope } | { kind: 'opaque' };

interface PyScope {
  parent?: PyScope;
  bindings: Map<string, Binding>;
  /** Assignments per name in this scope; a name assigned more than once is opaque. */
  counts: Map<string, number>;
}

export interface PyFrontendOptions {
  wanted: (api: string) => boolean;
  /** Factory functions returning instances of a class: ssl.create_default_context -> ssl.SSLContext. */
  factories: Readonly<Record<string, string>>;
  /** Method names reported even when the receiver cannot be resolved (api `?.name`). */
  wildcardMethods: ReadonlySet<string>;
  /** Attribute names whose assignments are reported. */
  attributes: ReadonlySet<string>;
}

export interface PyFrontendResult {
  calls: CallSite[];
  assigns: AssignSite[];
  imports: Set<string>;
  errors: number;
}

const MAX_DEPTH = 8;

export function analyzePython(source: string, opts: PyFrontendOptions): PyFrontendResult {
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
    for (let c = n.firstChild; c; c = c.nextSibling) out.push(c);
    return out;
  };

  // ---------------- scopes and declarations ----------------
  const newScope = (parent?: PyScope): PyScope => ({ parent, bindings: new Map(), counts: new Map() });
  const scopeOf = new Map<number, PyScope>();

  function bump(scope: PyScope, name: string) {
    scope.counts.set(name, (scope.counts.get(name) ?? 0) + 1);
  }

  function declareImport(scope: PyScope, node: SyntaxNode) {
    const parts = kids(node);
    const isFrom = parts[0]?.name === 'from';
    if (isFrom) {
      const importIdx = parts.findIndex((p) => p.name === 'import');
      const modParts = parts.slice(1, importIdx);
      if (modParts.some((p) => p.name === '.' && modParts.indexOf(p) === 0)) {
        // relative import: opaque names
        for (const p of parts.slice(importIdx + 1)) if (p.name === 'VariableName') scope.bindings.set(text(p), { kind: 'opaque' });
        return;
      }
      const mod = modParts.filter((p) => p.name === 'VariableName').map(text).join('.');
      imports.add(mod);
      const rest = parts.slice(importIdx + 1);
      for (let i = 0; i < rest.length; i++) {
        const p = rest[i];
        if (p.name !== 'VariableName') continue;
        let local = text(p);
        const imported = local;
        if (rest[i + 1]?.name === 'as' && rest[i + 2]?.name === 'VariableName') {
          local = text(rest[i + 2]);
          i += 2;
        }
        scope.bindings.set(local, { kind: 'api', api: `${mod}.${imported}` });
        bump(scope, local);
      }
      return;
    }
    // import a.b.c [as x], d
    let dotted: string[] = [];
    for (let i = 1; i <= parts.length; i++) {
      const p = parts[i];
      if (p && p.name === 'VariableName') dotted.push(text(p));
      else if (p && p.name === '.') continue;
      else if (p && p.name === 'as') {
        const alias = parts[i + 1];
        const mod = dotted.join('.');
        imports.add(mod);
        if (alias) scope.bindings.set(text(alias), { kind: 'api', api: mod });
        i += 1;
        dotted = [];
      } else {
        if (dotted.length) {
          imports.add(dotted.join('.'));
          scope.bindings.set(dotted[0], { kind: 'api', api: dotted[0] });
        }
        dotted = [];
      }
    }
  }

  /** First pass: collect bindings for every scope (module, function and class bodies). */
  function collect(node: SyntaxNode, scope: PyScope) {
    for (let c = node.firstChild; c; c = c.nextSibling) {
      switch (c.name) {
        case 'ImportStatement':
          declareImport(scope, c);
          break;
        case 'AssignStatement': {
          const parts = kids(c);
          const ops = parts.filter((p) => p.name === 'AssignOp' && text(p) === '=');
          if (ops.length === 1 && parts[0].name === 'VariableName' && parts[1]?.name === 'AssignOp') {
            const name = text(parts[0]);
            bump(scope, name);
            // `try: from x import y` / `except ImportError: y = None` keeps the import: None is never an API.
            const keepImport = parts[2] && text(parts[2]) === 'None' && scope.bindings.get(name)?.kind === 'api';
            if (!keepImport) scope.bindings.set(name, { kind: 'value', node: parts[2], scope });
          } else {
            for (const p of parts) if (p.name === 'VariableName' && parts.indexOf(p) < parts.indexOf(ops[ops.length - 1] ?? p)) {
              bump(scope, text(p));
              scope.bindings.set(text(p), { kind: 'opaque' });
            }
          }
          collect(c, scope);
          break;
        }
        case 'FunctionDefinition':
        case 'ClassDefinition': {
          const nameNode = kids(c).find((p) => p.name === 'VariableName');
          if (nameNode) {
            scope.bindings.set(text(nameNode), { kind: 'opaque' });
            bump(scope, text(nameNode));
          }
          // Simplification: methods also see class-level names (Python does not); documented in docs/ARCHITECTURE.md.
          const inner = newScope(scope);
          scopeOf.set(c.from, inner);
          if (c.name === 'FunctionDefinition') {
            const params = kids(c).find((p) => p.name === 'ParamList');
            if (params) for (const p of kids(params)) if (p.name === 'VariableName') inner.bindings.set(text(p), { kind: 'opaque' });
          }
          const body = kids(c).find((p) => p.name === 'Body');
          if (body) collect(body, inner);
          break;
        }
        case 'ForStatement':
        case 'WithStatement':
        case 'TryStatement':
        case 'IfStatement':
        case 'WhileStatement':
        case 'Body':
          // Names bound by for/with/except targets are opaque.
          for (const p of kids(c)) if (p.name === 'VariableName' && c.name !== 'Body' && c.name !== 'IfStatement' && c.name !== 'WhileStatement') {
            scope.bindings.set(text(p), { kind: 'opaque' });
            bump(scope, text(p));
          }
          collect(c, scope);
          break;
        default:
          if (c.type.isError) errors++;
          if (c.firstChild && c.name !== 'Body') collect(c, scope);
      }
    }
  }

  const root = newScope();
  collect(tree.topNode, root);

  // ---------------- evaluation ----------------
  function lookup(scope: PyScope | undefined, name: string): { b: Binding; s: PyScope } | undefined {
    for (let s = scope; s; s = s.parent) {
      const b = s.bindings.get(name);
      if (b) {
        if ((s.counts.get(name) ?? 0) > 1 && b.kind !== 'api') return { b: { kind: 'opaque' }, s };
        return { b, s };
      }
    }
    return undefined;
  }

  const evaluating = new Set<number>();

  function evaluate(n: SyntaxNode | null | undefined, scope: PyScope, depth = 0): Value {
    if (!n) return unknown('');
    if (depth > MAX_DEPTH || evaluating.has(n.from * 1e6 + n.to)) return unknown(text(n));
    const key = n.from * 1e6 + n.to;
    evaluating.add(key);
    try {
      return evalInner(n, scope, depth);
    } finally {
      evaluating.delete(key);
    }
  }

  function evalInner(n: SyntaxNode, scope: PyScope, depth: number): Value {
    switch (n.name) {
      case 'String':
        return pyString(text(n));
      case 'ContinuedString': {
        let out = '';
        for (const k of kids(n)) {
          const v = evaluate(k, scope, depth + 1);
          if (v.kind !== 'string') return unknown(text(n));
          out += v.value;
        }
        return { kind: 'string', value: out };
      }
      case 'Number': {
        const t = text(n).replace(/_/g, '');
        const v = /^0x/i.test(t) ? parseInt(t, 16) : Number(t);
        return Number.isFinite(v) ? { kind: 'number', value: v } : unknown(t);
      }
      case 'Boolean':
        return { kind: 'bool', value: text(n) === 'True' };
      case 'None':
        return { kind: 'null' };
      case 'VariableName': {
        const name = text(n);
        const found = lookup(scope, name);
        if (!found) return unknown(name);
        if (found.b.kind === 'api') return { kind: 'ref', api: found.b.api };
        if (found.b.kind === 'value') return evaluate(found.b.node, found.b.scope, depth + 1);
        return unknown(name);
      }
      case 'MemberExpression': {
        const parts = kids(n);
        if (parts.some((p) => p.name === '[')) {
          const obj = evaluate(parts[0], scope, depth + 1);
          const idx = evaluate(parts[2], scope, depth + 1);
          if (obj.kind === 'object' && idx.kind === 'string') return obj.props[idx.value] ?? unknown(text(n));
          return unknown(text(n));
        }
        const prop = parts.find((p) => p.name === 'PropertyName');
        if (!prop) return unknown(text(n));
        const obj = evaluate(parts[0], scope, depth + 1);
        if (obj.kind === 'ref') return { kind: 'ref', api: `${obj.api}.${text(prop)}` };
        if (obj.kind === 'call') return { kind: 'ref', api: `${instanceApi(obj.api)}().${text(prop)}` };
        return unknown(text(n));
      }
      case 'CallExpression': {
        const parts = kids(n);
        const callee = evaluate(parts[0], scope, depth + 1);
        if (callee.kind !== 'ref') return unknown(text(n));
        const { args, kwargs } = argList(parts.find((p) => p.name === 'ArgList'), scope, depth);
        return { kind: 'call', api: callee.api, args, kwargs };
      }
      case 'DictionaryExpression': {
        const props: Record<string, Value> = {};
        let spread = false;
        const parts = kids(n).filter((p) => !['{', '}', ',', ':'].includes(p.name));
        for (let i = 0; i + 1 < parts.length; i += 2) {
          const k = evaluate(parts[i], scope, depth + 1);
          if (k.kind === 'string') props[k.value] = evaluate(parts[i + 1], scope, depth + 1);
          else spread = true;
        }
        return { kind: 'object', props, spread };
      }
      case 'ArrayExpression':
      case 'TupleExpression':
        return { kind: 'array', items: kids(n).filter((p) => !['[', ']', '(', ')', ','].includes(p.name)).map((p) => evaluate(p, scope, depth + 1)) };
      case 'ParenthesizedExpression':
        return evaluate(kids(n).find((p) => p.name !== '(' && p.name !== ')'), scope, depth + 1);
      case 'BinaryExpression': {
        const parts = kids(n);
        const l = evaluate(parts[0], scope, depth + 1);
        const r = evaluate(parts[2], scope, depth + 1);
        const op = parts[1] ? text(parts[1]) : '';
        if (l.kind === 'string' && r.kind === 'string' && op === '+') return { kind: 'string', value: l.value + r.value };
        if (l.kind === 'number' && r.kind === 'number') {
          if (op === '*') return { kind: 'number', value: l.value * r.value };
          if (op === '+') return { kind: 'number', value: l.value + r.value };
          if (op === '**') return { kind: 'number', value: l.value ** r.value };
          if (op === '<<') return { kind: 'number', value: l.value << r.value };
        }
        return unknown(text(n));
      }
      default:
        return unknown(text(n));
    }
  }

  function instanceApi(api: string): string {
    return opts.factories[api] ?? api;
  }

  function argList(list: SyntaxNode | undefined, scope: PyScope, depth: number): { args: Value[]; kwargs: Record<string, Value> } {
    const args: Value[] = [];
    const kwargs: Record<string, Value> = {};
    if (!list) return { args, kwargs };
    const parts = kids(list).filter((p) => p.name !== '(' && p.name !== ')');
    // Split on commas.
    let cur: SyntaxNode[] = [];
    const groups: SyntaxNode[][] = [];
    for (const p of parts) {
      if (p.name === ',') {
        groups.push(cur);
        cur = [];
      } else cur.push(p);
    }
    if (cur.length) groups.push(cur);
    for (const g of groups) {
      if (g.length === 3 && g[0].name === 'VariableName' && g[1].name === 'AssignOp') kwargs[text(g[0])] = evaluate(g[2], scope, depth + 1);
      else if (g.length >= 1 && (g[0].name === '*' || g[0].name === '**' || text(g[0]) === '*' || text(g[0]) === '**')) args.push(unknown(g.map(text).join('')));
      else if (g.length === 1) args.push(evaluate(g[0], scope, depth + 1));
      else args.push(unknown(g.map(text).join(' ')));
    }
    return { args, kwargs };
  }

  // ---------------- second pass: report calls and assignments ----------------
  function report(node: SyntaxNode, scope: PyScope, inTest: boolean) {
    for (let c = node.firstChild; c; c = c.nextSibling) {
      let s = scope;
      let t = inTest;
      if (c.name === 'FunctionDefinition' || c.name === 'ClassDefinition') {
        s = scopeOf.get(c.from) ?? scope;
        const nameNode = kids(c).find((p) => p.name === 'VariableName');
        const name = nameNode ? text(nameNode) : '';
        if ((c.name === 'FunctionDefinition' && /^test_?/.test(name)) || (c.name === 'ClassDefinition' && /^Test/.test(name))) t = true;
      }
      if (c.name === 'CallExpression') reportCall(c, s, t);
      if (c.name === 'AssignStatement') reportAssign(c, s, t);
      report(c, s, t);
    }
  }

  const SIZE_ONLY = new Set(['digest_size', 'block_size', 'name', 'key_size']);

  function reportCall(n: SyntaxNode, scope: PyScope, inTest: boolean) {
    const parts = kids(n);
    const callee = evaluate(parts[0], scope, 0);
    let api: string | undefined = callee.kind === 'ref' ? callee.api : undefined;
    if (!api && parts[0].name === 'MemberExpression') {
      const prop = kids(parts[0]).find((p) => p.name === 'PropertyName');
      if (prop && opts.wildcardMethods.has(text(prop))) api = `?.${text(prop)}`;
    }
    if (!api || !opts.wanted(api)) return;
    // `sha1().digest_size`: the call only reads a size or name, so nothing is hashed or keyed.
    const parent = n.parent;
    if (parent?.name === 'MemberExpression' && parent.firstChild?.from === n.from && parent.firstChild?.to === n.to) {
      const member = kids(parent).find((p) => p.name === 'PropertyName');
      if (member && SIZE_ONLY.has(text(member))) return;
    }
    const { args, kwargs } = argList(parts.find((p) => p.name === 'ArgList'), scope, 0);
    const a = pos(n.from);
    const b = pos(n.to);
    calls.push({ api, args, kwargs, construct: false, line: a.line, column: a.column, endLine: b.line, endColumn: b.column, snippet: oneLine(text(n)), inTestBlock: inTest });
  }

  function reportAssign(n: SyntaxNode, scope: PyScope, inTest: boolean) {
    const parts = kids(n);
    if (parts[0]?.name !== 'MemberExpression' || parts[1]?.name !== 'AssignOp') return;
    const prop = kids(parts[0]).find((p) => p.name === 'PropertyName');
    if (!prop || !opts.attributes.has(text(prop))) return;
    const a = pos(n.from);
    const b = pos(n.to);
    assigns.push({ attribute: text(prop), value: evaluate(parts[2], scope, 0), line: a.line, column: a.column, endLine: b.line, endColumn: b.column, snippet: oneLine(text(n)), inTestBlock: inTest });
  }

  report(tree.topNode, root, false);
  return { calls, assigns, imports, errors };
}

/** Decode a Python string literal enough for algorithm names; f-strings with fields stay unknown. */
export function pyString(raw: string): Value {
  const m = /^([rRbBuUfF]{0,2})('''|"""|'|")([\s\S]*)\2$/.exec(raw);
  if (!m) return unknown(raw);
  const prefix = m[1].toLowerCase();
  const body = m[3];
  if (prefix.includes('f') && /\{[^{]/.test(body)) return unknown(raw);
  if (prefix.includes('r')) return { kind: 'string', value: body };
  return { kind: 'string', value: body.replace(/\\(['"\\])/g, '$1') };
}
