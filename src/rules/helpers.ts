/**
 * Shared building blocks for rules. A rule maps one resolved API to zero or more Drafts; the
 * detector wraps each Draft into an Observation with location, snippet and evidence.
 */
import type { Confidence, CryptoParams, LibraryRef, Operation, Purpose, Resolution } from '../core/model';
import { normalize, type Namespace } from '../registry/normalize';
import { describe, type CallSite, type Value } from '../detectors/ir';

export interface Draft {
  algorithmRaw?: string;
  algorithm?: string;
  params: CryptoParams;
  operation: Operation;
  purpose: Purpose;
  resolution: Resolution;
  confidence: Confidence;
  notes: string[];
}

export interface Rule {
  id: string;
  version: number;
  library: LibraryRef;
  apis: readonly string[];
  handle: (site: CallSite) => Draft[];
}

export function lib(name: string, ecosystem: LibraryRef['ecosystem']): LibraryRef {
  return { name, ecosystem };
}

/** A Draft from an algorithm value in a namespace; unresolved and unrecognized values stay honest. */
export function fromValue(v: Value | undefined, ns: Namespace, base: Omit<Draft, 'algorithmRaw' | 'algorithm' | 'resolution' | 'confidence' | 'notes'> & { notes?: string[]; confidence?: Confidence }): Draft {
  const notes = [...(base.notes ?? [])];
  if (v?.kind === 'string') {
    const n = normalize(v.value, ns);
    if (n) return { ...base, algorithmRaw: v.value, algorithm: n.algorithm, params: { ...n.params, ...defined(base.params) }, resolution: 'resolved', confidence: base.confidence ?? 'high', notes };
    notes.push(`Algorithm name "${v.value}" is not in the registry; classified as unknown.`);
    return { ...base, algorithmRaw: v.value, params: base.params, resolution: 'resolved', confidence: 'medium', notes };
  }
  notes.push(`Algorithm is not a constant in the source (${describe(v)}); it is decided at runtime.`);
  return { ...base, algorithmRaw: undefined, params: base.params, resolution: 'unresolved', confidence: base.confidence ?? 'high', notes };
}

/** A Draft whose algorithm the API fixes (hashlib.sha1, Ed25519PrivateKey.generate). */
export function implied(algorithm: string, base: Omit<Draft, 'algorithm' | 'resolution' | 'confidence' | 'notes'> & { notes?: string[]; confidence?: Confidence }): Draft {
  return { ...base, algorithm, algorithmRaw: base.algorithmRaw ?? algorithm, resolution: 'api-implied', confidence: base.confidence ?? 'high', notes: base.notes ?? [] };
}

/** Drop undefined keys so they don't override normalized parameters. */
export function defined<T extends object>(o: T): Partial<T> {
  const out: Partial<T> = {};
  for (const [k, v] of Object.entries(o)) if (v !== undefined) (out as Record<string, unknown>)[k] = v;
  return out;
}

export function lastSegment(api: string | undefined): string | undefined {
  if (!api) return undefined;
  const parts = api.replace(/\(\)/g, '').split('.');
  return parts[parts.length - 1];
}

/** Map table rules: api suffix -> fixed algorithm, used for families like hashlib.sha256. */
export function table<T>(prefix: string, entries: Record<string, T>): Map<string, T> {
  return new Map(Object.entries(entries).map(([k, v]) => [`${prefix}${k}`, v]));
}
