/**
 * CycloneDX 1.7 CBOM. One cryptographic-asset component per distinct algorithm + parameters, with
 * every source location as an evidence occurrence; libraries as library components with
 * `provides` links. Only properties the scan established are written; nothing is filled in.
 */
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js';
import type { Finding, ScanResult } from '../core/model';
import { lookup } from '../registry/algorithms';

const CURVES: Record<string, string> = {
  'P-192': 'nist/P-192', 'P-224': 'nist/P-224', 'P-256': 'nist/P-256', 'P-384': 'nist/P-384', 'P-521': 'nist/P-521',
  secp256k1: 'secg/secp256k1', brainpoolP256r1: 'brainpool/brainpoolP256r1', brainpoolP384r1: 'brainpool/brainpoolP384r1', brainpoolP512r1: 'brainpool/brainpoolP512r1',
  'BLS12-381': 'bls/BLS12-381', 'BLS12-377': 'bls/BLS12-377', BN254: 'bn/bn254',
  Curve25519: 'other/Curve25519', Curve448: 'other/Curve448',
};
const MODES = new Set(['cbc', 'ecb', 'ccm', 'gcm', 'cfb', 'ofb', 'ctr']);
const FUNCS: Record<string, string> = { keygen: 'keygen', 'key-import': 'other', sign: 'sign', verify: 'verify', encrypt: 'encrypt', decrypt: 'decrypt', digest: 'digest', tag: 'tag', keyderive: 'keyderive', 'key-agree': 'keyderive', encapsulate: 'encapsulate', decapsulate: 'decapsulate', configure: 'other', other: 'other' };

function family(f: Finding): string | undefined {
  if (f.algorithm === 'RSA') {
    if (f.purpose === 'authentication') return f.params.padding === 'pss' ? 'RSASSA-PSS' : f.params.padding === 'pkcs1v15' ? 'RSASSA-PKCS1' : undefined;
    if (f.purpose === 'data-encryption' || f.purpose === 'key-establishment') return f.params.padding === 'oaep' ? 'RSAES-OAEP' : f.params.padding === 'pkcs1v15' ? 'RSAES-PKCS1' : undefined;
    return undefined;
  }
  return lookup(f.algorithm)?.cdxFamily;
}

function assetKey(f: Finding): string {
  const p = f.params;
  return [f.algorithm ?? `unresolved:${f.api}`, f.primitive, p.parameterSet, p.keySize, p.curve, p.mode, p.padding, p.hash, p.tlsMinVersion, p.tlsGroups?.join(':')].map((x) => x ?? '').join('|');
}

function assetName(f: Finding): string {
  const p = f.params;
  if (!f.algorithm) return `unresolved (${f.api})`;
  if (f.algorithm === 'TLS') return `TLS${p.tlsMinVersion ? ` (min ${p.tlsMinVersion})` : ''}`;
  const parts = [p.parameterSet && p.parameterSet !== 'classical-groups' ? p.parameterSet : f.algorithm];
  if (p.keySize && !p.parameterSet) parts.push(String(p.keySize));
  if (p.curve && !/25519|448/.test(f.algorithm)) parts.push(p.curve);
  if (p.mode) parts.push(p.mode.toUpperCase());
  if (p.padding && f.algorithm === 'RSA') parts.push(p.padding.toUpperCase());
  if (p.hash && f.algorithm !== p.hash) parts.push(p.hash);
  return parts.join('-');
}

const slug = (s: string) => s.replace(/[^A-Za-z0-9._-]+/g, '-').replace(/^-|-$/g, '').slice(0, 80);

export function deterministicUuid(seed: string): string {
  const h = bytesToHex(sha256(utf8ToBytes(seed)));
  const variant = ((parseInt(h[16], 16) & 0x3) | 0x8).toString(16);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-${variant}${h.slice(17, 20)}-${h.slice(20, 32)}`;
}

export function toCbom(r: ScanResult): object {
  const findings = r.findings.filter((f) => !f.suppressed);
  const groups = new Map<string, Finding[]>();
  for (const f of findings) {
    const k = assetKey(f);
    groups.set(k, [...(groups.get(k) ?? []), f]);
  }
  const usedRefs = new Set<string>();
  const uniqueRef = (base: string) => {
    let ref = base;
    for (let i = 2; usedRefs.has(ref); i++) ref = `${base}-${i}`;
    usedRefs.add(ref);
    return ref;
  };

  const components: object[] = [];
  const providers = new Map<string, Set<string>>();
  const assetOf = new Map<string, string>();
  const libRef = (name: string) => `lib/${slug(name.toLowerCase())}`;

  for (const [, fs] of [...groups.entries()].sort(([a], [b]) => (a < b ? -1 : 1))) {
    const f = fs[0];
    const ref = uniqueRef(`crypto/${f.algorithm === 'TLS' ? 'protocol' : 'algorithm'}/${slug(assetName(f))}`);
    const p = f.params;
    const entry = lookup(f.algorithm);
    const functions = [...new Set(fs.map((x) => FUNCS[x.operation]))].sort();
    let cryptoProperties: Record<string, unknown>;
    if (f.algorithm === 'TLS') {
      cryptoProperties = { assetType: 'protocol', protocolProperties: { type: 'tls', ...(p.tlsMinVersion ? { version: p.tlsMinVersion.replace(/^TLSv/, '') } : {}) } };
    } else {
      const fam = family(f);
      const curve = p.curve ? CURVES[p.curve] : undefined;
      const algorithmProperties: Record<string, unknown> = {
        primitive: f.primitive,
        ...(fam ? { algorithmFamily: fam } : {}),
        ...(p.parameterSet && p.parameterSet !== 'classical-groups' ? { parameterSetIdentifier: p.parameterSet } : p.keySize ? { parameterSetIdentifier: String(p.keySize) } : {}),
        ...(curve ? { ellipticCurve: curve } : {}),
        ...(p.mode ? { mode: MODES.has(p.mode) ? p.mode : 'other' } : {}),
        ...(p.padding ? { padding: p.padding === 'pkcs1v15' || p.padding === 'oaep' || p.padding === 'raw' ? p.padding : 'other' } : {}),
        cryptoFunctions: functions,
        ...(f.classicalSecurityBits !== undefined ? { classicalSecurityLevel: f.classicalSecurityBits } : {}),
        ...(f.nistQuantumLevel !== undefined ? { nistQuantumSecurityLevel: Math.max(0, Math.min(6, f.nistQuantumLevel)) } : {}),
      };
      cryptoProperties = { assetType: 'algorithm', algorithmProperties, ...(entry?.oid ? { oid: entry.oid } : {}) };
    }
    components.push({
      type: 'cryptographic-asset',
      'bom-ref': ref,
      name: assetName(f),
      cryptoProperties,
      evidence: {
        occurrences: fs.map((x) => ({
          location: x.location.path,
          line: x.location.line,
          offset: x.location.column,
          symbol: x.api,
          additionalContext: x.snippet,
        })),
      },
      properties: [
        { name: 'pqcshift:quantum-status', value: f.quantum },
        { name: 'pqcshift:classical-status', value: f.classical },
        { name: 'pqcshift:purpose', value: [...new Set(fs.map((x) => x.purpose))].sort().join(',') },
        { name: 'pqcshift:migration-action', value: f.migration.action },
        { name: 'pqcshift:finding-ids', value: fs.map((x) => x.id).join(',') },
      ],
    });
    for (const x of fs) {
      assetOf.set(x.fingerprint, ref);
      const lr = libRef(x.library.name);
      providers.set(lr, (providers.get(lr) ?? new Set()).add(ref));
    }
  }

  // Certificates: one certificate asset each, related to the algorithm asset of its key and signature.
  const certs = new Map<string, Finding>();
  for (const f of findings) if (f.certificate && !certs.has(f.certificate.sha256)) certs.set(f.certificate.sha256, f);
  for (const [hash, f] of [...certs.entries()].sort(([a], [b]) => (a < b ? -1 : 1))) {
    const c = f.certificate!;
    const cn = /(?:^|, )CN=([^,]+)/.exec(c.subject)?.[1];
    const ext = /\.([A-Za-z0-9]+)$/.exec(f.location.path)?.[1];
    const algRef = assetOf.get(f.fingerprint);
    components.push({
      type: 'cryptographic-asset',
      'bom-ref': uniqueRef(`crypto/certificate/${hash.slice(0, 16)}`),
      name: cn ?? c.subject,
      cryptoProperties: {
        assetType: 'certificate',
        certificateProperties: {
          serialNumber: c.serialNumber,
          subjectName: c.subject,
          issuerName: c.issuer,
          notValidBefore: c.notValidBefore,
          notValidAfter: c.notValidAfter,
          certificateFormat: 'X.509',
          ...(ext ? { certificateFileExtension: ext.toLowerCase() } : {}),
          fingerprint: { alg: 'SHA-256', content: hash },
          ...(algRef ? { relatedCryptographicAssets: [{ type: 'algorithm', ref: algRef }] } : {}),
        },
      },
      evidence: { occurrences: findings.filter((x) => x.certificate?.sha256 === hash).map((x) => ({ location: x.location.path, line: x.location.line })) },
      properties: [{ name: 'pqcshift:finding-ids', value: findings.filter((x) => x.certificate?.sha256 === hash).map((x) => x.id).join(',') }],
    });
  }

  const libs = new Map<string, object>();
  for (const f of findings) {
    const lr = libRef(f.library.name);
    if (!libs.has(lr)) libs.set(lr, { type: 'library', 'bom-ref': lr, name: f.library.name, ...(f.library.ecosystem !== 'builtin' ? { purl: `pkg:${f.library.ecosystem}/${encodeURIComponent(f.library.name).replaceAll('%2F', '/')}` } : {}) });
  }
  for (const l of r.libraries) {
    const lr = libRef(l.library.name);
    const version = l.library.version && /^[\w.+-]+$/.test(l.library.version.replace(/^[=~^<>!]+/, '')) ? l.library.version.replace(/^[=~^<>!]+/, '') : undefined;
    // Go module versions in go.mod are exact (v1.2.3); npm and PyPI ranges are not.
    const exact = !!l.library.version && (/^(==)?\d[\w.+-]*$/.test(l.library.version) || (l.library.ecosystem === 'golang' && /^v\d[\w.+-]*$/.test(l.library.version)));
    libs.set(lr, {
      type: 'library', 'bom-ref': lr, name: l.library.name,
      ...(exact && version ? { version } : {}),
      purl: `pkg:${l.library.ecosystem}/${encodeURIComponent(l.library.name).replaceAll('%2F', '/')}${exact && version ? `@${version}` : ''}`,
      properties: [{ name: 'pqcshift:declared-in', value: l.manifest }, ...(l.library.version ? [{ name: 'pqcshift:version-range', value: l.library.version }] : []), { name: 'pqcshift:quantum-status', value: l.quantum }],
    });
  }
  const appRef = 'application';
  const dependencies = [
    { ref: appRef, dependsOn: [...libs.keys()].sort() },
    ...[...libs.keys()].sort().map((lr) => ({ ref: lr, ...(providers.get(lr) ? { provides: [...providers.get(lr)!].sort() } : {}) })),
  ];

  return {
    $schema: 'http://cyclonedx.org/schema/bom-1.7.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.7',
    serialNumber: `urn:uuid:${deterministicUuid(`${r.target}|${r.startedAt}|${findings.map((f) => f.fingerprint).join(',')}`)}`,
    version: 1,
    metadata: {
      timestamp: r.startedAt,
      tools: { components: [{ type: 'application', name: 'pqcshift', version: r.tool.version, externalReferences: [{ type: 'website', url: 'https://github.com/markusweldon/pqcshift' }] }] },
      component: { type: 'application', 'bom-ref': appRef, name: r.target },
      properties: [{ name: 'pqcshift:as-of', value: r.asOf }, { name: 'pqcshift:policies', value: r.policies.map((p) => `${p.id}@${p.version}`).join(',') }],
    },
    components: [...components, ...[...libs.values()]],
    dependencies,
  };
}
