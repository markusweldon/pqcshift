import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import Ajv from 'ajv';
import AjvDraft04 from 'ajv-draft-04';
import addFormats from 'ajv-formats';
import { describe, expect, it } from 'vitest';
import { scan } from '../src/core/scan';
import { toCbom, toMarkdown, toSarif } from '../src/export/index';
import { BUILTIN_PACKS } from '../src/policy/packs';
import { HERE, NOW, PROJECT, tempProject } from './helpers';

const schema = (f: string) => JSON.parse(readFileSync(join(HERE, '..', 'schemas', 'vendor', f), 'utf8'));
const cdx = new Ajv({ strict: false, allErrors: true, logger: false });
addFormats(cdx);
cdx.addFormat('iri-reference', true).addFormat('idn-email', true);
for (const f of ['spdx.schema.json', 'jsf-0.82.schema.json', 'cryptography-defs.schema.json']) cdx.addSchema(schema(f), f);
const validCbom = cdx.compile(schema('bom-1.7.schema.json'));
const sarifAjv = new AjvDraft04({ strict: false, allErrors: true, logger: false });
addFormats(sarifAjv);
const validSarif = sarifAjv.compile(schema('sarif-schema-2.1.0.json'));

const packs = Object.values(BUILTIN_PACKS);
const project = scan(PROJECT, { packs, now: NOW }).result;
const empty = scan(tempProject({ 'a.txt': 'hello' }), { packs, now: NOW }).result;

describe('CycloneDX 1.7 CBOM', () => {
  it('names BLS signatures and pairing curves the way CycloneDX does', () => {
    const dir = tempProject({ 'a.py': 'from py_ecc.bls import G2ProofOfPossession as bls\nfrom py_ecc.bn128 import pairing\nbls.Sign(sk, m)\npairing(p, q)\n' });
    const cbom = toCbom(scan(dir, { packs, now: NOW }).result);
    expect(validCbom(cbom), JSON.stringify(validCbom.errors?.slice(0, 3))).toBe(true);
    const text = JSON.stringify(cbom);
    for (const part of ['"algorithmFamily":"BLS"', '"ellipticCurve":"bls/BLS12-381"', '"ellipticCurve":"bn/bn254"']) expect(text).toContain(part);
  });

  it('validates against the official schema', () => {
    for (const r of [project, empty]) expect(validCbom(toCbom(r)), JSON.stringify(validCbom.errors?.slice(0, 3))).toBe(true);
  });

  it('groups usages into assets with every occurrence as evidence', () => {
    const bom = toCbom(project) as { components: { type: string; name: string; cryptoProperties?: { algorithmProperties?: { primitive: string; ellipticCurve?: string } }; evidence?: { occurrences: unknown[] } }[]; dependencies: { ref: string; provides?: string[] }[] };
    const x25519 = bom.components.find((c) => c.name === 'X25519-Curve25519' || c.name.startsWith('X25519'))!;
    expect(x25519.evidence!.occurrences).toHaveLength(2);
    expect(x25519.cryptoProperties!.algorithmProperties!.primitive).toBe('key-agree');
    const libs = bom.components.filter((c) => c.type === 'library').map((c) => c.name.toLowerCase());
    expect(libs).toEqual(expect.arrayContaining(['cryptography', 'jsonwebtoken', 'node-forge', 'pyjwt']));
    expect(new Set(libs).size).toBe(libs.length);
    expect(bom.dependencies.some((d) => d.provides?.length)).toBe(true);
  });

  it('records certificates as certificate assets linked to their algorithm', () => {
    type C = { type: string; name: string; 'bom-ref': string; cryptoProperties?: { assetType: string; certificateProperties?: { subjectName: string; notValidAfter: string; fingerprint: { content: string }; relatedCryptographicAssets?: { ref: string }[] } } };
    const bom = toCbom(project) as { components: C[] };
    const certs = bom.components.filter((c) => c.cryptoProperties?.assetType === 'certificate');
    expect(certs.map((c) => c.name).sort()).toEqual(['legacy.invalid', 'pqshift-fixture.invalid']);
    for (const c of certs) {
      expect(c.cryptoProperties!.certificateProperties!.fingerprint.content).toMatch(/^[0-9a-f]{64}$/);
      const rel = c.cryptoProperties!.certificateProperties!.relatedCryptographicAssets![0].ref;
      expect(bom.components.some((x) => x['bom-ref'] === rel)).toBe(true);
    }
  });

  it('judges certificate expiry by the as-of date, not the clock', () => {
    const later = scan(PROJECT, { packs, now: NOW, asOf: '2037-01-01' }).result;
    const expired = (r: typeof project) => r.findings.filter((f) => f.notes.some((n) => n.startsWith('The certificate expired'))).length;
    expect(expired(project)).toBe(0);
    expect(expired(later)).toBe(2);
  });

  it('is byte-for-byte reproducible for the same scan', () => {
    expect(JSON.stringify(toCbom(project))).toBe(JSON.stringify(toCbom(project)));
  });
});

describe('SARIF 2.1.0', () => {
  it('validates against the official schema', () => {
    for (const r of [project, empty]) expect(validSarif(toSarif(r)), JSON.stringify(validSarif.errors?.slice(0, 3))).toBe(true);
  });

  it('has stable fingerprints, relative paths and only rules it uses', () => {
    const s = toSarif(project) as { runs: { tool: { driver: { rules: { id: string }[] } }; results: { ruleId: string; partialFingerprints: Record<string, string>; locations: { physicalLocation: { artifactLocation: { uri: string } } }[] }[] }[] };
    const run = s.runs[0];
    const used = new Set(run.results.map((r) => r.ruleId));
    expect(run.tool.driver.rules.map((r) => r.id).sort()).toEqual([...used].sort());
    for (const r of run.results) {
      expect(r.partialFingerprints['pqcshiftFingerprint/v1']).toMatch(/^[0-9a-f]{32}$/);
      expect(r.locations[0].physicalLocation.artifactLocation.uri).not.toMatch(/^\//);
    }
    expect(used).toContain('pqcshift/quantum-vulnerable-signature');
    expect(used).toContain('pqcshift/broken-crypto');
  });
});

describe('Markdown migration plan', () => {
  const md = toMarkdown(project);
  it('orders by evidence: broken today before harvest-now-decrypt-later before signatures', () => {
    const i = (s: string) => md.indexOf(s);
    expect(i('## Broken today')).toBeGreaterThan(0);
    expect(i('## Broken today')).toBeLessThan(i('## Key establishment and encryption'));
    expect(i('## Key establishment and encryption')).toBeLessThan(i('## Signatures and authentication'));
  });
  it('lists coverage gaps and every finding id', () => {
    expect(md).toContain('**Not analyzed** (language not supported yet): rust 1');
    for (const f of project.findings) expect(md).toContain(f.id);
  });
  it('says so when nothing was found', () => {
    expect(toMarkdown(empty)).toContain('No cryptographic usage was found');
  });
  it('escapes table-breaking characters from source code', () => {
    const r = scan(tempProject({ 'a.js': "require('crypto').createHash('md5' /* | ` */)" }), { packs, now: NOW }).result;
    expect(toMarkdown(r)).toMatch(/\\\||ˋ/);
  });
});
