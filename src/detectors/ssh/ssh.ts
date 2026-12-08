/**
 * OpenSSH configuration and public keys: what a server or client allows for key exchange, host
 * and user keys, ciphers and MACs, and which key types are deployed. Browser-safe (no Node
 * built-ins). Public keys are read only as far as their type and RSA modulus length.
 */
import type { CryptoParams, Observation, Purpose } from '../../core/model';

type Kind = 'kex' | 'sig' | 'cipher' | 'mac';
interface Alg { algorithm?: string; params: CryptoParams; notes?: string[] }

const SHA = (s: string) => ({ sha1: 'SHA-1', sha256: 'SHA-256', sha384: 'SHA-384', sha512: 'SHA-512' })[s];
const NIST = (s: string) => ({ nistp256: 'P-256', nistp384: 'P-384', nistp521: 'P-521' })[s];
const DH_GROUPS: Record<string, number> = { group1: 1024, group14: 2048, group15: 3072, group16: 4096, group17: 6144, group18: 8192 };

/** Normalizes an OpenSSH algorithm name. Undefined when the name is not recognized. */
export function sshAlgorithm(raw: string, kind: Kind): Alg | undefined {
  const name = raw.toLowerCase().replace(/-cert(-v0[01]@openssh\.com)?$/, '');
  if (kind === 'kex') {
    if (/^mlkem768x25519-sha256$/.test(name)) return { algorithm: 'X25519MLKEM768', params: { parameterSet: 'X25519MLKEM768', hash: 'SHA-256' }, notes: ['SSH hybrid key exchange: ML-KEM-768 (FIPS 203) with X25519 (OpenSSH 9.9 and later; the default from OpenSSH 10.0).'] };
    if (name === 'mlkem768nistp256-sha256') return { algorithm: 'SecP256r1MLKEM768', params: { parameterSet: 'SecP256r1MLKEM768', hash: 'SHA-256' }, notes: ['SSH hybrid key exchange: ML-KEM-768 (FIPS 203) with ECDH P-256.'] };
    if (/^sntrup761x25519-sha512(@openssh\.com)?$/.test(name)) return { algorithm: 'sntrup761x25519', params: { hash: 'SHA-512' } };
    if (/^curve25519-sha256(@libssh\.org)?$/.test(name)) return { algorithm: 'X25519', params: { curve: 'Curve25519', hash: 'SHA-256' } };
    if (/^curve448-sha512$/.test(name)) return { algorithm: 'X448', params: { curve: 'Curve448', hash: 'SHA-512' } };
    let m = /^ecdh-sha2-(nistp256|nistp384|nistp521)$/.exec(name);
    if (m) return { algorithm: 'ECDH', params: { curve: NIST(m[1]) } };
    m = /^diffie-hellman-(group\d+)-(sha1|sha256|sha512)$/.exec(name);
    if (m && DH_GROUPS[m[1]]) return { algorithm: 'DH', params: { keySize: DH_GROUPS[m[1]], hash: SHA(m[2]) } };
    m = /^diffie-hellman-group-exchange-(sha1|sha256)$/.exec(name);
    if (m) return { algorithm: 'DH', params: { hash: SHA(m[1]) }, notes: ['Group exchange: the group size is negotiated at connection time (OpenSSH moduli file).'] };
    return undefined;
  }
  if (kind === 'sig') {
    if (name === 'ssh-mldsa44-ed25519') return { algorithm: 'MLDSA44-Ed25519', params: { parameterSet: 'ML-DSA-44' }, notes: ['Hybrid signature: ML-DSA-44 (FIPS 204) and Ed25519, both must verify.'] };
    if (name === 'ssh-mldsa87-p384') return { algorithm: 'MLDSA87-P384', params: { parameterSet: 'ML-DSA-87', curve: 'P-384' }, notes: ['Hybrid signature: ML-DSA-87 (FIPS 204) and ECDSA P-384, both must verify.'] };
    if (/^(ssh-ed25519|sk-ssh-ed25519(@openssh\.com)?)$/.test(name)) return { algorithm: 'Ed25519', params: {} };
    if (name === 'ssh-ed448') return { algorithm: 'Ed448', params: {} };
    let m = /^(?:sk-)?ecdsa-sha2-(nistp256|nistp384|nistp521)(@openssh\.com)?$/.exec(name);
    if (m) return { algorithm: 'ECDSA', params: { curve: NIST(m[1]), hash: { nistp256: 'SHA-256', nistp384: 'SHA-384', nistp521: 'SHA-512' }[m[1]] } };
    m = /^rsa-sha2-(256|512)$/.exec(name);
    if (m) return { algorithm: 'RSA', params: { padding: 'pkcs1v15', hash: `SHA-${m[1]}` } };
    if (name === 'ssh-rsa') return { algorithm: 'RSA', params: { padding: 'pkcs1v15', hash: 'SHA-1' }, notes: ['As a signature algorithm, ssh-rsa means RSA with SHA-1 (disabled by default since OpenSSH 8.8). As a key type it also covers rsa-sha2-256/512.'] };
    if (name === 'ssh-dss') return { algorithm: 'DSA', params: { hash: 'SHA-1' } };
    return undefined;
  }
  if (kind === 'cipher') {
    let m = /^aes(128|192|256)-(ctr|cbc)$/.exec(name);
    if (m) return { algorithm: 'AES', params: { keySize: Number(m[1]), mode: m[2] } };
    m = /^aes(128|256)-gcm@openssh\.com$/.exec(name);
    if (m) return { algorithm: 'AES', params: { keySize: Number(m[1]), mode: 'gcm' } };
    if (name === 'chacha20-poly1305@openssh.com') return { algorithm: 'ChaCha20-Poly1305', params: {} };
    if (name === '3des-cbc') return { algorithm: '3DES', params: { mode: 'cbc' } };
    if (/^arcfour(128|256)?$/.test(name)) return { algorithm: 'RC4', params: {} };
    if (name === 'blowfish-cbc') return { algorithm: 'Blowfish', params: { mode: 'cbc' } };
    if (name === 'cast128-cbc') return { algorithm: 'CAST5', params: { mode: 'cbc' } };
    if (name === 'none') return { algorithm: 'none', params: {} };
    return undefined;
  }
  let m = /^hmac-(sha1|md5|sha2-256|sha2-512)(-96)?(-etm@openssh\.com)?$/.exec(name);
  if (m) return { algorithm: 'HMAC', params: { hash: { sha1: 'SHA-1', md5: 'MD5', 'sha2-256': 'SHA-256', 'sha2-512': 'SHA-512' }[m[1]] } };
  m = /^umac-(64|128)(-etm)?@openssh\.com$/.exec(name);
  if (m) return { algorithm: 'UMAC', params: { parameterSet: `UMAC-${m[1]}` } };
  return undefined;
}

/** Directive (lower case) -> what its values are and what they are for. */
const DIRECTIVES: Record<string, { kind: Kind; purpose: Purpose }> = {
  kexalgorithms: { kind: 'kex', purpose: 'key-establishment' },
  hostkeyalgorithms: { kind: 'sig', purpose: 'authentication' },
  pubkeyacceptedalgorithms: { kind: 'sig', purpose: 'authentication' },
  pubkeyacceptedkeytypes: { kind: 'sig', purpose: 'authentication' },
  hostbasedacceptedalgorithms: { kind: 'sig', purpose: 'authentication' },
  hostbasedacceptedkeytypes: { kind: 'sig', purpose: 'authentication' },
  hostbasedkeytypes: { kind: 'sig', purpose: 'authentication' },
  casignaturealgorithms: { kind: 'sig', purpose: 'authentication' },
  ciphers: { kind: 'cipher', purpose: 'data-encryption' },
  macs: { kind: 'mac', purpose: 'integrity' },
};
const HOST_KEY_FILE = /ssh_host_(rsa|dsa|ecdsa|ed25519)_key(\.pub)?$/;
const TEMPLATED = /\{\{|\{%|<%|\$\{|@@/;

export function isSshConfig(path: string): boolean {
  const p = path.toLowerCase();
  const base = p.split('/').pop()!;
  return /^(sshd?_config|opensshd?\.conf|sshd\.conf)(\.(j2|jinja2?|erb|tmpl|tpl|template|in|epp))?$/.test(base) || /\/sshd?_config\.d\/[^/]+\.conf$/.test(`/${p}`) || /(^|\/)\.ssh\/config$/.test(p);
}

export function isSshKeyList(path: string): boolean {
  return /^(authorized_keys2?|(ssh_)?known_hosts2?)$/.test(path.toLowerCase().split('/').pop()!);
}

const base64Bytes = (b64: string): Uint8Array | undefined => {
  try {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return undefined;
  }
};

/** RSA modulus length from an ssh-rsa public key blob (string type, mpint e, mpint n). */
export function sshRsaBits(blob: Uint8Array): number | undefined {
  let at = 0;
  const next = (): Uint8Array | undefined => {
    if (at + 4 > blob.length) return undefined;
    const n = ((blob[at] << 24) | (blob[at + 1] << 16) | (blob[at + 2] << 8) | blob[at + 3]) >>> 0;
    if (n > blob.length - at - 4) return undefined;
    const v = blob.subarray(at + 4, at + 4 + n);
    at += 4 + n;
    return v;
  };
  const type = next();
  const name = type ? String.fromCharCode(...type) : '';
  if (name !== 'ssh-rsa' && name !== 'ssh-rsa-cert-v01@openssh.com') return undefined;
  if (name !== 'ssh-rsa') next(); // a certificate's nonce comes before e and n
  next();
  const n = next();
  return n && n.length ? (n.length - (n[0] === 0 ? 1 : 0)) * 8 : undefined;
}

export function detectSshConfig(path: string, source: string): Observation[] {
  const out: Observation[] = [];
  const lines = source.split('\n');
  lines.forEach((raw, i) => {
    const text = raw.replace(/#.*/, '').trim();
    const m = /^([A-Za-z]+)(?:\s*=\s*|\s+)(.+)$/.exec(text);
    if (!m) return;
    const directive = m[1].toLowerCase();
    const value = m[2].trim().replace(/^"(.*)"$/, '$1');
    const col = raw.indexOf(m[1]) + 1;
    const at = { path, line: i + 1, column: col, endLine: i + 1, endColumn: raw.length + 1 };
    const common = { ruleVersion: 1, location: at, language: 'ssh' as const, evidence: 'config-file' as const, library: { name: 'OpenSSH', ecosystem: 'builtin' as const }, snippet: text.slice(0, 160) };
    if (directive === 'hostkey') {
      const t = HOST_KEY_FILE.exec(value);
      const alg = t ? sshAlgorithm(t[1] === 'rsa' ? 'ssh-rsa' : t[1] === 'dsa' ? 'ssh-dss' : t[1] === 'ed25519' ? 'ssh-ed25519' : 'ecdsa-sha2-nistp256', 'sig') : undefined;
      out.push({
        ...common, ruleId: 'ssh.config.host-key', api: 'sshd_config.HostKey', algorithmRaw: t?.[1], algorithm: alg?.algorithm,
        params: t?.[1] === 'rsa' || t?.[1] === 'ecdsa' ? {} : alg?.params ?? {},
        operation: 'configure', purpose: 'authentication', resolution: t ? 'resolved' : 'unresolved', confidence: t ? 'medium' : 'low',
        notes: [t ? `Host key type taken from the file name${t[1] === 'ecdsa' ? '; the curve is not in the name' : t[1] === 'rsa' ? '; the size is not in the name' : ''}.` : 'Host key type not visible from the file name.'],
      });
      return;
    }
    const d = DIRECTIVES[directive];
    if (!d) return;
    const api = `ssh_config.${m[1]}`;
    if (TEMPLATED.test(value)) {
      out.push({ ...common, ruleId: `ssh.config.${d.kind}`, api, params: {}, operation: 'configure', purpose: d.purpose, resolution: 'unresolved', confidence: 'medium', notes: ['The value is filled in by a template; check the rendered configuration.'] });
      return;
    }
    const prefix = /^[+\-^]/.exec(value)?.[0];
    // `-list` removes algorithms from the defaults: nothing listed is enabled by this line.
    if (prefix === '-') return;
    const names = value.replace(/^[+\-^]/, '').split(',').map((s) => s.trim()).filter(Boolean);
    const parsed = names.map((n) => ({ raw: n, alg: sshAlgorithm(n, d.kind) }));
    const hybrid = parsed.find((p) => ['X25519MLKEM768', 'SecP256r1MLKEM768', 'sntrup761x25519'].includes(p.alg?.algorithm ?? ''));
    for (const p of parsed) {
      if (/[*?]/.test(p.raw)) continue; // wildcard patterns select from the defaults
      const notes = [...(p.alg?.notes ?? [])];
      if (prefix === '+') notes.push('Added to the OpenSSH defaults, which depend on the installed version.');
      if (prefix === '^') notes.push('Placed ahead of the OpenSSH defaults, which depend on the installed version.');
      if (hybrid && p.alg && d.kind === 'kex' && p !== hybrid && ['X25519', 'X448', 'ECDH', 'DH'].includes(p.alg.algorithm!)) {
        notes.push(`Fallback for peers without ${hybrid.raw}. Remove it once every client and server supports the hybrid.`);
      }
      if (!p.alg) notes.push('Algorithm name not recognized by PQCShift.');
      out.push({
        ...common, ruleId: `ssh.config.${d.kind}`, api, snippet: `${m[1]} … ${p.raw}`, algorithmRaw: p.raw, algorithm: p.alg?.algorithm, params: p.alg?.params ?? {},
        operation: 'configure', purpose: d.purpose, resolution: p.alg ? 'resolved' : 'unresolved', confidence: 'high', notes,
      });
    }
  });
  return out;
}

const KEY_LINE = /(?:^|\s)((?:sk-)?(?:ssh|ecdsa)-[a-z0-9-]+(?:@openssh\.com)?)\s+(AAAA[A-Za-z0-9+/]+=*)/;

/** OpenSSH public keys: `.pub` files, authorized_keys and known_hosts. Type and size only. */
export function detectSshKeys(path: string, source: string): Observation[] {
  const out: Observation[] = [];
  const known = /known_hosts/i.test(path);
  for (const [i, raw] of source.split('\n').entries()) {
    const line = i + 1;
    const text = raw.trim();
    if (!text || text.startsWith('#')) continue;
    const m = KEY_LINE.exec(text);
    if (!m) continue;
    const alg = sshAlgorithm(m[1], 'sig');
    const params: CryptoParams = { ...(alg?.params.curve ? { curve: alg.params.curve } : {}), ...(alg?.params.parameterSet ? { parameterSet: alg.params.parameterSet } : {}) };
    if (alg?.algorithm === 'RSA') {
      const blob = base64Bytes(m[2]);
      const bits = blob ? sshRsaBits(blob) : undefined;
      if (bits) params.keySize = bits;
    }
    const marker = /^@(cert-authority|revoked)\b/.exec(text)?.[1];
    if (marker === 'revoked') continue; // a deny-list entry, not a key in use
    const role = marker === 'cert-authority' ? 'SSH certificate authority key' : known ? 'SSH host key' : /authorized_keys/i.test(path) ? 'Authorized SSH user key' : 'SSH public key';
    const comment = /authorized_keys|\.pub$/i.test(path) ? text.slice(text.indexOf(m[2]) + m[2].length).trim().slice(0, 60) : '';
    out.push({
      ruleId: 'ssh.public-key', ruleVersion: 1, location: { path, line, column: 1 }, language: 'ssh', evidence: 'config-file',
      snippet: `${m[1]} AAAA… (${alg?.algorithm ?? 'unknown'}${params.keySize ? `-${params.keySize}` : ''}${params.curve ? ` ${params.curve}` : ''})${comment ? ` ${comment}` : ''}`,
      api: 'openssh.public-key', library: { name: 'OpenSSH', ecosystem: 'builtin' }, algorithmRaw: m[1], algorithm: alg?.algorithm, params,
      operation: 'key-import', purpose: 'authentication', resolution: alg ? 'resolved' : 'unresolved', confidence: 'high',
      notes: [`${role}. PQCShift reads the key type and size only.`, ...(alg ? [] : ['Key type not recognized by PQCShift.'])],
    });
  }
  return out;
}

export function detectSsh(path: string, source: string): Observation[] {
  return isSshConfig(path) ? detectSshConfig(path, source) : detectSshKeys(path, source);
}
