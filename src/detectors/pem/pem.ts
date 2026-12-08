/**
 * PEM objects committed to a repository: X.509 certificates, public keys and private keys.
 * Reports algorithm, size, curve, signature algorithm and validity. Never reads or emits key
 * values: private keys are parsed only as far as the AlgorithmIdentifier and the modulus length.
 */
import { X509Certificate, createPublicKey } from 'node:crypto';
import type { CryptoParams, Observation } from '../../core/model';

const BLOCK = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/g;

const SIG_OIDS: Record<string, { alg: string; hash?: string; padding?: string; parameterSet?: string }> = {
  '1.2.840.113549.1.1.4': { alg: 'RSA', hash: 'MD5', padding: 'pkcs1v15' },
  '1.2.840.113549.1.1.5': { alg: 'RSA', hash: 'SHA-1', padding: 'pkcs1v15' },
  '1.2.840.113549.1.1.11': { alg: 'RSA', hash: 'SHA-256', padding: 'pkcs1v15' },
  '1.2.840.113549.1.1.12': { alg: 'RSA', hash: 'SHA-384', padding: 'pkcs1v15' },
  '1.2.840.113549.1.1.13': { alg: 'RSA', hash: 'SHA-512', padding: 'pkcs1v15' },
  '1.2.840.113549.1.1.10': { alg: 'RSA', padding: 'pss' },
  '1.2.840.10045.4.1': { alg: 'ECDSA', hash: 'SHA-1' },
  '1.2.840.10045.4.3.2': { alg: 'ECDSA', hash: 'SHA-256' },
  '1.2.840.10045.4.3.3': { alg: 'ECDSA', hash: 'SHA-384' },
  '1.2.840.10045.4.3.4': { alg: 'ECDSA', hash: 'SHA-512' },
  '1.2.840.10040.4.3': { alg: 'DSA', hash: 'SHA-1' },
  '1.3.101.112': { alg: 'Ed25519' },
  '1.3.101.113': { alg: 'Ed448' },
  '2.16.840.1.101.3.4.3.17': { alg: 'ML-DSA', parameterSet: 'ML-DSA-44' },
  '2.16.840.1.101.3.4.3.18': { alg: 'ML-DSA', parameterSet: 'ML-DSA-65' },
  '2.16.840.1.101.3.4.3.19': { alg: 'ML-DSA', parameterSet: 'ML-DSA-87' },
};
const KEY_OIDS: Record<string, string> = {
  '1.2.840.113549.1.1.1': 'RSA', '1.2.840.113549.1.1.10': 'RSA', '1.2.840.10040.4.1': 'DSA', '1.2.840.10045.2.1': 'EC',
  '1.3.101.110': 'X25519', '1.3.101.111': 'X448', '1.3.101.112': 'Ed25519', '1.3.101.113': 'Ed448', '1.2.840.113549.1.3.1': 'DH',
  '2.16.840.1.101.3.4.3.17': 'ML-DSA', '2.16.840.1.101.3.4.3.18': 'ML-DSA', '2.16.840.1.101.3.4.3.19': 'ML-DSA',
  '2.16.840.1.101.3.4.4.1': 'ML-KEM', '2.16.840.1.101.3.4.4.2': 'ML-KEM', '2.16.840.1.101.3.4.4.3': 'ML-KEM',
};
const CURVE_OIDS: Record<string, string> = { '1.2.840.10045.3.1.7': 'P-256', '1.3.132.0.34': 'P-384', '1.3.132.0.35': 'P-521', '1.3.132.0.10': 'secp256k1', '1.3.132.0.33': 'P-224', '1.2.840.10045.3.1.1': 'P-192' };
const NODE_CURVES: Record<string, string> = { prime256v1: 'P-256', secp384r1: 'P-384', secp521r1: 'P-521', secp256k1: 'secp256k1', secp224r1: 'P-224' };
const NODE_TYPES: Record<string, string> = { rsa: 'RSA', 'rsa-pss': 'RSA', dsa: 'DSA', ec: 'EC', ed25519: 'Ed25519', ed448: 'Ed448', x25519: 'X25519', x448: 'X448', dh: 'DH' };

// ---------- minimal DER reader (lengths and OIDs only) ----------
interface Tlv { tag: number; start: number; len: number; end: number }

function tlv(buf: Buffer, pos: number): Tlv | undefined {
  if (pos + 2 > buf.length) return undefined;
  const tag = buf[pos];
  let len = buf[pos + 1];
  let start = pos + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4 || start + n > buf.length) return undefined;
    len = 0;
    for (let i = 0; i < n; i++) len = (len << 8) | buf[start + i];
    start += n;
  }
  if (start + len > buf.length) return undefined;
  return { tag, start, len, end: start + len };
}

function children(buf: Buffer, t: Tlv): Tlv[] {
  const out: Tlv[] = [];
  for (let p = t.start; p < t.end; ) {
    const c = tlv(buf, p);
    if (!c) break;
    out.push(c);
    p = c.end;
  }
  return out;
}

function oid(buf: Buffer, t: Tlv | undefined): string | undefined {
  if (!t || t.tag !== 0x06 || t.len === 0) return undefined;
  const bytes = buf.subarray(t.start, t.end);
  const parts = [Math.floor(bytes[0] / 40), bytes[0] % 40];
  let v = 0;
  for (let i = 1; i < bytes.length; i++) {
    v = v * 128 + (bytes[i] & 0x7f);
    if (!(bytes[i] & 0x80)) {
      parts.push(v);
      v = 0;
    }
  }
  return parts.join('.');
}

/** Certificate.signatureAlgorithm OID. */
function certSigOid(der: Buffer): string | undefined {
  const cert = tlv(der, 0);
  if (!cert) return undefined;
  const [, sigAlg] = children(der, cert);
  return sigAlg ? oid(der, children(der, sigAlg)[0]) : undefined;
}

/** PKCS#8 PrivateKeyInfo: algorithm, curve and (RSA) modulus bits; the key itself is not read. */
function pkcs8Info(der: Buffer): { alg?: string; curve?: string; bits?: number } {
  const top = tlv(der, 0);
  if (!top) return {};
  const [, algId, keyOctets] = children(der, top);
  if (!algId) return {};
  const [algOid, param] = children(der, algId);
  const alg = KEY_OIDS[oid(der, algOid) ?? ''];
  const curve = param ? CURVE_OIDS[oid(der, param) ?? ''] : undefined;
  let bits: number | undefined;
  if (alg === 'RSA' && keyOctets?.tag === 0x04) bits = rsaModulusBits(der, tlv(der, keyOctets.start));
  return { alg, curve, bits };
}

/** RSAPrivateKey: SEQUENCE { version, modulus, ... } -> modulus length in bits. */
function rsaModulusBits(der: Buffer, seq: Tlv | undefined): number | undefined {
  if (!seq || seq.tag !== 0x30) return undefined;
  const [, modulus] = children(der, seq);
  if (!modulus || modulus.tag !== 0x02) return undefined;
  let len = modulus.len;
  let p = modulus.start;
  while (len > 0 && der[p] === 0) {
    p++;
    len--;
  }
  return len > 0 ? (len - 1) * 8 + (32 - Math.clz32(der[p])) : undefined;
}

function sec1Curve(der: Buffer): string | undefined {
  const top = tlv(der, 0);
  if (!top) return undefined;
  for (const c of children(der, top)) if (c.tag === 0xa0) return CURVE_OIDS[oid(der, tlv(der, c.start)) ?? ''];
  return undefined;
}

function lineOf(source: string, offset: number): number {
  let n = 1;
  for (let i = 0; i < offset && i < source.length; i++) if (source.charCodeAt(i) === 10) n++;
  return n;
}

function keyAlgorithm(type: string | undefined, details: { modulusLength?: number; namedCurve?: string } | undefined): { algorithm?: string; params: CryptoParams } {
  const algorithm = type ? NODE_TYPES[type] ?? (type.startsWith('ml-dsa') ? 'ML-DSA' : type.startsWith('ml-kem') ? 'ML-KEM' : type.startsWith('slh-dsa') ? 'SLH-DSA' : undefined) : undefined;
  const params: CryptoParams = {};
  if (details?.modulusLength) params.keySize = details.modulusLength;
  if (details?.namedCurve) params.curve = NODE_CURVES[details.namedCurve] ?? details.namedCurve;
  if (type?.startsWith('ml-') || type?.startsWith('slh-')) params.parameterSet = type.toUpperCase();
  return { algorithm, params };
}

/**
 * openssh-key-v1: magic, cipher, kdf, kdf options, key count, then the public key in the clear.
 * Only that public section is read, never the (possibly encrypted) private section.
 */
const SSH_TYPES: Record<string, { alg: string; curve?: string }> = {
  'ssh-ed25519': { alg: 'Ed25519' }, 'sk-ssh-ed25519@openssh.com': { alg: 'Ed25519' }, 'ssh-ed448': { alg: 'Ed448' },
  'ssh-rsa': { alg: 'RSA' }, 'ssh-dss': { alg: 'DSA' },
  'ecdsa-sha2-nistp256': { alg: 'ECDSA', curve: 'P-256' }, 'ecdsa-sha2-nistp384': { alg: 'ECDSA', curve: 'P-384' }, 'ecdsa-sha2-nistp521': { alg: 'ECDSA', curve: 'P-521' },
  'sk-ecdsa-sha2-nistp256@openssh.com': { alg: 'ECDSA', curve: 'P-256' },
};
/** Reads SSH wire-format length-prefixed strings; undefined past the end. */
function sshReader(buf: Buffer, at = 0) {
  return {
    string(): Buffer | undefined {
      if (at + 4 > buf.length) return undefined;
      const n = buf.readUInt32BE(at);
      if (n > buf.length - at - 4) return undefined;
      const v = buf.subarray(at + 4, at + 4 + n);
      at += 4 + n;
      return v;
    },
    uint32(): number | undefined {
      if (at + 4 > buf.length) return undefined;
      at += 4;
      return buf.readUInt32BE(at - 4);
    },
  };
}

export function opensshInfo(buf: Buffer): { alg?: string; curve?: string; bits?: number } {
  const MAGIC = 'openssh-key-v1\0';
  if (buf.subarray(0, MAGIC.length).toString('latin1') !== MAGIC) return {};
  const r = sshReader(buf, MAGIC.length);
  if (!r.string() || !r.string() || !r.string() || !r.uint32()) return {}; // cipher, kdf, kdf options, key count
  const pub = r.string();
  if (!pub) return {};
  const p = sshReader(pub);
  const t = SSH_TYPES[p.string()?.toString('latin1') ?? ''];
  if (!t) return {};
  let bits: number | undefined;
  if (t.alg === 'RSA') {
    p.string(); // public exponent
    const n = p.string();
    if (n) bits = (n.length - (n[0] === 0 ? 1 : 0)) * 8;
  }
  return { alg: t.alg, curve: t.curve, bits };
}

export function detectPem(path: string, source: string): Observation[] {
  const out: Observation[] = [];
  const base = (line: number, kind: string): Pick<Observation, 'ruleVersion' | 'location' | 'language' | 'evidence' | 'library'> & { ruleId: string; api: string } => ({
    ruleId: `pem.${kind}`, ruleVersion: 1, location: { path, line, column: 1 }, language: 'pem', evidence: 'pem-object', library: { name: 'PEM', ecosystem: 'builtin' }, api: `pem.${kind}`,
  });
  for (const m of source.matchAll(BLOCK)) {
    const label = m[1];
    const line = lineOf(source, m.index ?? 0);
    let der: Buffer;
    try {
      der = Buffer.from(m[2].replace(/[^A-Za-z0-9+/=]/g, ''), 'base64');
    } catch {
      continue;
    }
    if (label === 'CERTIFICATE') {
      try {
        const cert = new X509Certificate(der);
        const key = keyAlgorithm(cert.publicKey.asymmetricKeyType, cert.publicKey.asymmetricKeyDetails as { modulusLength?: number; namedCurve?: string });
        const sig = SIG_OIDS[certSigOid(der) ?? ''];
        const notes: string[] = [];
        const cn = /CN=([^\n,]+)/.exec(cert.subject)?.[1];
        const expires = new Date(cert.validTo);
        const selfSigned = cert.subject === cert.issuer;
        // Expiry is judged against the scan's as-of date in buildFindings, never the clock, so scans stay reproducible.
        notes.push(`Certificate${cn ? ` for ${cn}` : ''}, valid until ${expires.toISOString().slice(0, 10)}${selfSigned ? ' (self-signed)' : ''}.`);
        const certificate = {
          subject: cert.subject.split('\n').join(', '),
          issuer: cert.issuer.split('\n').join(', '),
          serialNumber: cert.serialNumber.toLowerCase(),
          notValidBefore: new Date(cert.validFrom).toISOString(),
          notValidAfter: expires.toISOString(),
          sha256: cert.fingerprint256.replace(/:/g, '').toLowerCase(),
          selfSigned,
        };
        if (sig) notes.push(`Signed with ${sig.alg}${sig.hash ? ` and ${sig.hash}` : ''}.`);
        const algorithm = key.algorithm === 'EC' ? 'ECDSA' : key.algorithm;
        out.push({
          ...base(line, 'certificate'),
          snippet: `-----BEGIN CERTIFICATE----- ${cn ? `CN=${cn}` : ''} (${algorithm ?? 'unknown key'}${key.params.keySize ? `-${key.params.keySize}` : ''}${key.params.curve ? ` ${key.params.curve}` : ''})`.replace(/\s+/g, ' '),
          algorithmRaw: algorithm, algorithm, params: { ...key.params, ...(sig?.hash ? { hash: sig.hash } : {}), ...(sig?.padding && algorithm === 'RSA' ? { padding: sig.padding } : {}) },
          operation: 'verify', purpose: 'authentication', resolution: 'resolved', confidence: 'high', notes, certificate,
        });
      } catch {
        out.push({ ...base(line, 'certificate'), snippet: '-----BEGIN CERTIFICATE----- (unparseable)', params: {}, operation: 'other', purpose: 'authentication', resolution: 'unresolved', confidence: 'low', notes: ['Certificate block could not be parsed.'] });
      }
      continue;
    }
    if (label === 'PUBLIC KEY' || label === 'RSA PUBLIC KEY') {
      try {
        const k = createPublicKey({ key: der, format: 'der', type: label === 'PUBLIC KEY' ? 'spki' : 'pkcs1' });
        const key = keyAlgorithm(k.asymmetricKeyType, k.asymmetricKeyDetails as { modulusLength?: number; namedCurve?: string });
        out.push({ ...base(line, 'public-key'), snippet: `-----BEGIN ${label}----- (${key.algorithm ?? 'unknown'}${key.params.keySize ? `-${key.params.keySize}` : ''}${key.params.curve ? ` ${key.params.curve}` : ''})`, algorithmRaw: key.algorithm, algorithm: key.algorithm, params: key.params, operation: 'key-import', purpose: key.algorithm === 'X25519' || key.algorithm === 'ML-KEM' ? 'key-establishment' : key.algorithm === 'Ed25519' || key.algorithm === 'ML-DSA' ? 'authentication' : 'unknown', resolution: 'resolved', confidence: 'high', notes: [] });
      } catch {
        out.push({ ...base(line, 'public-key'), snippet: `-----BEGIN ${label}----- (unparseable)`, params: {}, operation: 'key-import', purpose: 'unknown', resolution: 'unresolved', confidence: 'low', notes: ['Public key block could not be parsed.'] });
      }
      continue;
    }
    if (/PRIVATE KEY$/.test(label)) {
      let info: { alg?: string; curve?: string; bits?: number } = {};
      if (label === 'PRIVATE KEY') info = pkcs8Info(der);
      else if (label === 'RSA PRIVATE KEY') info = { alg: 'RSA', bits: rsaModulusBits(der, tlv(der, 0)) };
      else if (label === 'EC PRIVATE KEY') info = { alg: 'EC', curve: sec1Curve(der) };
      else if (label === 'DSA PRIVATE KEY') info = { alg: 'DSA' };
      else if (label === 'OPENSSH PRIVATE KEY') info = opensshInfo(der);
      const params: CryptoParams = {};
      if (info.bits) params.keySize = info.bits;
      if (info.curve) params.curve = info.curve;
      const notes = ['A private key is committed to the repository. Treat it as compromised: rotate it and remove it from history. PQCShift reports only its type and size.'];
      if (!info.alg) notes.push(label === 'ENCRYPTED PRIVATE KEY' ? 'Encrypted key: algorithm not readable without the passphrase.' : 'Key format not recognized: algorithm not read.');
      else if (label === 'OPENSSH PRIVATE KEY') notes.push('Type and size read from the key\'s public section (openssh-key-v1 header).');
      out.push({ ...base(line, 'private-key'), snippet: `-----BEGIN ${label}----- (${info.alg ?? 'unknown'}${info.bits ? `-${info.bits}` : ''}${info.curve ? ` ${info.curve}` : ''}, contents not read)`, algorithmRaw: info.alg, algorithm: info.alg, params, operation: 'key-import', purpose: info.alg === 'Ed25519' || info.alg === 'ML-DSA' || (label === 'OPENSSH PRIVATE KEY' && info.alg) ? 'authentication' : 'unknown', resolution: info.alg ? 'resolved' : 'unresolved', confidence: 'high', notes });
    }
  }
  return out;
}
