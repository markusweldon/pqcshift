/**
 * TLS drafts shared by the Java and Go rules: versions, cipher suites and key exchange groups as
 * configured, with the same group logic as the JavaScript rules (a hybrid ML-KEM group anywhere in
 * the list wins; a list of only classical groups is pinned classical).
 */
import type { CryptoParams } from '../core/model';
import { normalizeTlsGroup } from '../registry/normalize';
import { defined, type Draft } from './helpers';

export interface TlsInput {
  min?: string;
  max?: string;
  ciphers?: string;
  /** Group names as configured; undefined when the code leaves them to the runtime. */
  groups?: string[];
  /** Said when groups are left to the runtime. */
  runtimeNote: string;
  /** The value was present but could not be resolved. */
  unresolved?: boolean;
}

export function tlsDraft(t: TlsInput): Draft {
  const params: CryptoParams = defined({ tlsMinVersion: t.min, tlsMaxVersion: t.max, tlsCiphers: t.ciphers, tlsGroups: t.groups });
  const notes: string[] = [];
  let algorithm = 'TLS';
  let resolution: Draft['resolution'] = 'resolved';
  if (t.groups?.length) {
    const norm = t.groups.map((g) => normalizeTlsGroup(g));
    const hybrid = norm.find((n) => n && /MLKEM|ML-KEM/.test(n.algorithm));
    if (hybrid) {
      algorithm = hybrid.algorithm;
      params.parameterSet = hybrid.params.parameterSet;
      notes.push(`Key exchange groups include ${hybrid.algorithm}; classical groups remain as fallback for older peers.`);
    } else if (norm.every(Boolean)) {
      params.parameterSet = 'classical-groups';
      notes.push(`Key exchange is pinned to classical groups (${t.groups.join(', ')}): no post-quantum or hybrid group can be negotiated.`);
    }
  } else {
    notes.push(t.runtimeNote);
    resolution = 'library-default';
  }
  if (t.unresolved) {
    resolution = 'unresolved';
    notes.push('Part of this TLS configuration is not a constant in the source.');
  }
  return { algorithmRaw: t.groups?.join(':') ?? 'TLS', algorithm, params, operation: 'configure', purpose: 'transport-security', resolution, confidence: 'high', notes };
}

const ORDER = ['SSLv2', 'SSLv3', 'TLSv1', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3'];

/** The lowest and highest of a list of protocol versions, in the registry's spelling. */
export function versionRange(versions: string[]): { min?: string; max?: string } {
  const known = versions.filter((v) => ORDER.includes(v)).sort((a, b) => ORDER.indexOf(a) - ORDER.indexOf(b));
  return { min: known[0], max: known[known.length - 1] };
}
