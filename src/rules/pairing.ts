/**
 * Pairing-based cryptography in all four languages: BLS signatures, pairings called directly, and the
 * zero-knowledge proof systems built on them (Groth16, KZG-based PLONK). The US government's joint
 * statement of December 30, 2026 lists it among the most vulnerable public-key cryptography.
 *
 * Only the calls that sign, verify, create keys, prove or compute a pairing are read. Point arithmetic
 * and serialization on their own say nothing about use and would only repeat the finding.
 */
import type { LibraryRef, Operation } from '../core/model';
import { apiOf } from '../detectors/ir';
import { defined, implied, lastSegment, lib, type Draft, type Rule } from './helpers';

const BLS381 = 'BLS12-381';

/** The operation a method name states: `fastAggregateVerify`, `KeyGen`, `sign_with`. */
function operationOf(method: string): Operation {
  if (/verify/i.test(method)) return 'verify';
  if (/sign|prove/i.test(method)) return 'sign';
  if (/key_?gen|deriveMaster|^SecretKey$|^setup$/i.test(method)) return 'keygen';
  if (/^from|^deserialize/i.test(method)) return 'key-import';
  return 'other';
}

const bls = (raw: string, operation: Operation, curve?: string, notes: string[] = []): Draft[] => [implied('BLS', { algorithmRaw: raw, params: defined({ curve }), operation, purpose: 'authentication', notes })];
const pairing = (raw: string, curve?: string, notes: string[] = []): Draft[] => [implied('Pairing', { algorithmRaw: raw, params: defined({ curve }), operation: 'other', purpose: 'unknown', notes })];
const proof = (raw: string, method: string, curve?: string): Draft[] => {
  const operation = operationOf(method);
  return [implied('Pairing', { algorithmRaw: raw, params: defined({ curve }), operation: operation === 'sign' ? 'other' : operation, purpose: 'unknown', notes: [`${raw} is a zero-knowledge proof system whose soundness rests on a pairing.`, ...(curve ? [] : ['The curve comes from the circuit or key files.'])] })];
};

/** A rule whose APIs all belong to one BLS signature library on one curve. */
const blsRule = (id: string, library: LibraryRef, apis: string[], curve?: string): Rule => ({
  id, version: 1, library, apis, handle: (s) => bls('BLS', operationOf(lastSegment(s.api)!), curve),
});
const cross = (prefixes: string[], methods: string[]) => prefixes.flatMap((p) => methods.map((m) => `${p}.${m}`));

// ---------------- JavaScript and TypeScript ----------------

const NOBLE_CURVES: Record<string, string> = { bls12_381: BLS381, bn254: 'BN254' };
const nobleBls: Rule = {
  id: 'js.noble-curves.bls', version: 1, library: lib('@noble/curves', 'npm'),
  apis: [
    ...cross(['@noble/curves.bls12_381', '@noble/curves.bls12_381.longSignatures', '@noble/curves.bls12_381.shortSignatures'], ['sign', 'verify', 'verifyBatch']),
    ...cross(['@noble/curves.bls12_381'], ['signShortSignature', 'verifyShortSignature']), // version 1
  ],
  handle: (s) => bls('BLS', operationOf(lastSegment(s.api)!), BLS381),
};
const noblePairing: Rule = {
  id: 'js.noble-curves.pairing', version: 1, library: lib('@noble/curves', 'npm'),
  apis: cross(Object.keys(NOBLE_CURVES).map((c) => `@noble/curves.${c}`), ['pairing', 'pairingBatch']),
  handle: (s) => pairing('pairing', NOBLE_CURVES[s.api.split('.')[1]]),
};
const nobleBlsOld: Rule = {
  id: 'js.noble-bls12-381', version: 1, library: lib('@noble/bls12-381', 'npm'), apis: cross(['@noble/bls12-381'], ['sign', 'verify', 'verifyBatch', 'pairing']),
  handle: (s) => (s.api.endsWith('.pairing') ? pairing('pairing', BLS381) : bls('BLS', operationOf(lastSegment(s.api)!), BLS381)),
};
const BLST_KEYS = ['fromKeygen', 'deriveMasterEip2333', 'fromBytes', 'fromHex'];
const chainsafeBlst = blsRule('js.chainsafe-blst', lib('@chainsafe/blst', 'npm'), [
  ...cross(['@chainsafe/blst'], ['verify', 'aggregateVerify', 'fastAggregateVerify', 'verifyMultipleAggregateSignatures']),
  ...cross(['@chainsafe/blst.SecretKey'], BLST_KEYS),
  ...BLST_KEYS.map((k) => `@chainsafe/blst.SecretKey.${k}().sign`),
], BLS381);
const chainsafeBls = blsRule('js.chainsafe-bls', lib('@chainsafe/bls', 'npm'), [
  ...cross(['@chainsafe/bls'], ['sign', 'verify', 'verifyAggregate', 'verifyMultiple', 'verifyMultipleSignatures', 'asyncVerify', 'asyncVerifyAggregate', 'asyncVerifyMultiple']),
  ...['fromKeygen', 'fromBytes', 'fromHex'].flatMap((k) => [`@chainsafe/bls.SecretKey.${k}`, `@chainsafe/bls.SecretKey.${k}().sign`]),
], BLS381);
const blsEthWasm = blsRule('js.bls-eth-wasm', lib('bls-eth-wasm', 'npm'), ['SecretKey', 'SecretKey().sign', 'deserializeHexStrToSecretKey', 'deserializeHexStrToSecretKey().sign', 'multiVerify'].map((m) => `bls-eth-wasm.${m}`));
const mclWasm: Rule = {
  id: 'js.mcl-wasm', version: 1, library: lib('mcl-wasm', 'npm'), apis: ['mcl-wasm.pairing', 'mcl-wasm.millerLoop'],
  handle: () => pairing('pairing'),
};
const snarkjs: Rule = {
  id: 'js.snarkjs', version: 1, library: lib('snarkjs', 'npm'),
  apis: [...cross(['snarkjs.groth16'], ['prove', 'fullProve', 'verify']), ...cross(['snarkjs.plonk', 'snarkjs.fflonk'], ['setup', 'prove', 'fullProve', 'verify'])],
  handle: (s) => proof({ groth16: 'Groth16', plonk: 'PLONK', fflonk: 'FFLONK' }[s.api.split('.')[1]]!, lastSegment(s.api)!),
};
export const JS_PAIRING: Rule[] = [nobleBls, noblePairing, nobleBlsOld, chainsafeBlst, chainsafeBls, blsEthWasm, mclWasm, snarkjs];

// ---------------- Python ----------------

const pyEccBls = blsRule('py.py-ecc.bls', lib('py_ecc', 'pypi'),
  ['py_ecc.bls', 'py_ecc.bls.ciphersuites'].flatMap((m) => cross(['G2Basic', 'G2MessageAugmentation', 'G2ProofOfPossession'].map((c) => `${m}.${c}`), ['KeyGen', 'Sign', 'Verify', 'AggregateVerify', 'FastAggregateVerify', 'PopProve', 'PopVerify'])), BLS381);
const PY_ECC_CURVES: Record<string, string> = { bls12_381: BLS381, optimized_bls12_381: BLS381, bn128: 'BN254', optimized_bn128: 'BN254' };
const pyEccPairing: Rule = {
  id: 'py.py-ecc.pairing', version: 1, library: lib('py_ecc', 'pypi'), apis: Object.keys(PY_ECC_CURVES).map((c) => `py_ecc.${c}.pairing`),
  handle: (s) => pairing('pairing', PY_ECC_CURVES[s.api.split('.')[1]]),
};
const CHIA_SCHEMES = ['BasicSchemeMPL', 'AugSchemeMPL', 'PopSchemeMPL'];
const CHIA_METHODS = ['key_gen', 'sign', 'verify', 'aggregate_verify'];
const blspy = blsRule('py.blspy', lib('blspy', 'pypi'), [...cross(CHIA_SCHEMES.map((c) => `blspy.${c}`), CHIA_METHODS), ...cross(['blspy.PopSchemeMPL'], ['pop_prove', 'pop_verify', 'fast_aggregate_verify'])], BLS381);
const chiaRs = blsRule('py.chia-rs', lib('chia_rs', 'pypi'), cross(['chia_rs.AugSchemeMPL'], CHIA_METHODS), BLS381);
export const PY_PAIRING: Rule[] = [pyEccBls, pyEccPairing, blspy, chiaRs];

// ---------------- Go ----------------

const golang = (name: string) => lib(name, 'golang');
const CIRCL = 'github.com/cloudflare/circl';
const circlBls = blsRule('go.circl.bls', golang(CIRCL), cross([`${CIRCL}/sign/bls`], ['KeyGen', 'Sign', 'Verify', 'VerifyAggregate']), BLS381);
const circlPairing: Rule = {
  id: 'go.circl.pairing', version: 1, library: golang(CIRCL), apis: cross([`${CIRCL}/ecc/bls12381`], ['Pair', 'ProdPair', 'ProdPairFrac']), handle: () => pairing('pairing', BLS381),
};
const GNARK_CRYPTO = 'github.com/consensys/gnark-crypto';
const GNARK_CURVES: Record<string, string> = { bn254: 'BN254', 'bls12-381': BLS381, 'bls12-377': 'BLS12-377', 'bls24-315': 'BLS24-315', 'bls24-317': 'BLS24-317', 'bw6-633': 'BW6-633', 'bw6-761': 'BW6-761' };
const gnarkCrypto: Rule = {
  id: 'go.gnark-crypto.pairing', version: 1, library: golang(GNARK_CRYPTO),
  apis: cross(Object.keys(GNARK_CURVES).map((c) => `${GNARK_CRYPTO}/ecc/${c}`), ['Pair', 'PairingCheck', 'PairFixedQ', 'PairingCheckFixedQ', 'MillerLoop', 'MillerLoopFixedQ']),
  handle: (s) => pairing('pairing', GNARK_CURVES[/\/ecc\/([\w-]+)\.\w+$/.exec(s.api)![1]]),
};
const GNARK = 'github.com/consensys/gnark';
const gnark: Rule = {
  id: 'go.gnark', version: 1, library: golang(GNARK), apis: cross([`${GNARK}/backend/groth16`, `${GNARK}/backend/plonk`], ['Setup', 'Prove', 'Verify']),
  handle: (s) => proof(s.api.includes('/groth16.') ? 'Groth16' : 'PLONK', lastSegment(s.api)!),
};
const BLST = 'github.com/supranational/blst/bindings/go';
const blst = blsRule('go.blst', golang('github.com/supranational/blst'), [
  ...cross([BLST], ['KeyGen', 'KeyGenV3', 'KeyGenV45', 'KeyGenV5', 'CoreVerifyPkInG1', 'CoreVerifyPkInG2']),
  ...cross([`${BLST}.P1Affine()`, `${BLST}.P2Affine()`], ['Sign', 'Verify', 'VerifyCompressed', 'AggregateVerify', 'AggregateVerifyCompressed', 'FastAggregateVerify', 'MultipleAggregateVerify']),
], BLS381);
const HERUMI = 'github.com/herumi/bls-eth-go-binary/bls';
const HERUMI_CURVES: Record<string, string> = { BLS12_381: BLS381, CurveFp254BNb: 'BN254' };
const herumi: Rule = {
  id: 'go.herumi-bls', version: 1, library: golang('github.com/herumi/bls-eth-go-binary'), apis: [`${HERUMI}.Init`, `${HERUMI}.Pairing`, `${HERUMI}.VerifyPairing`],
  handle: (s) => (s.api.endsWith('.Init') ? bls('BLS', 'configure', HERUMI_CURVES[lastSegment(apiOf(s.args[0])) ?? '']) : s.api.endsWith('.VerifyPairing') ? bls('BLS', 'verify') : pairing('pairing')),
};
/** golang.org/x/crypto/bn256 and cloudflare/bn256 use their own 256-bit BN curves; go-ethereum's package is alt_bn128. */
const BN256: Record<string, [string, string]> = {
  'golang.org/x/crypto/bn256': ['golang.org/x/crypto', 'BN256'],
  'github.com/cloudflare/bn256': ['github.com/cloudflare/bn256', 'BN256'],
  'github.com/ethereum/go-ethereum/crypto/bn256': ['github.com/ethereum/go-ethereum', 'BN254'],
};
const bn256: Rule[] = Object.entries(BN256).map(([pkg, [library, curve]]) => ({
  id: `go.bn256.${library.split('/').pop()}`, version: 1, library: golang(library), apis: cross([pkg], library.endsWith('go-ethereum') ? ['PairingCheck'] : ['Pair']),
  handle: () => pairing('pairing', curve, library === 'golang.org/x/crypto' ? ['golang.org/x/crypto/bn256 is deprecated by its authors because of its weakened security.'] : []),
}));
const kilic: Rule = {
  id: 'go.kilic-bls12-381', version: 1, library: golang('github.com/kilic/bls12-381'), apis: ['github.com/kilic/bls12-381.NewEngine'], handle: () => pairing('pairing', BLS381),
};
const KYBER = 'github.com/drand/kyber';
const kyberSchemes = [`${KYBER}/sign/bls`, `${KYBER}/sign/bdn`, `${KYBER}/sign/tbls`].flatMap((p) => (p.endsWith('tbls') ? ['NewThresholdSchemeOnG1', 'NewThresholdSchemeOnG2'] : ['NewSchemeOnG1', 'NewSchemeOnG2']).map((f) => `${p}.${f}`));
const kyber: Rule = {
  id: 'go.drand-kyber.bls', version: 1, library: golang(KYBER), apis: kyberSchemes, handle: () => bls('BLS', 'configure', undefined, ['The curve follows the pairing suite passed in.']),
};
export const GO_PAIRING: Rule[] = [circlBls, circlPairing, gnarkCrypto, gnark, blst, herumi, ...bn256, kilic, kyber];

// ---------------- Java ----------------

const JB = 'supranational.blst';
const JBLST_KEYGEN = ['keygen', 'keygen_v3', 'keygen_v4_5', 'keygen_v5'];
const jblst = blsRule('java.jblst', lib('tech.pegasys/jblst', 'maven'), [
  ...cross([`${JB}.SecretKey()`], JBLST_KEYGEN),
  ...['P1', 'P2'].flatMap((p) => [`${JB}.${p}().sign_with`, `${JB}.${p}().hash_to().sign_with`, `${JB}.${p}().encode_to().sign_with`]),
  ...['P1_Affine', 'P2_Affine'].map((p) => `${JB}.${p}().core_verify`),
  `${JB}.Pairing().finalverify`,
], BLS381);
const MILAGRO = 'org.apache.milagro.amcl';
const MILAGRO_CURVES: Record<string, string> = { BLS381: BLS381, BLS383: 'BLS12-383', BLS461: 'BLS12-461', BLS24: 'BLS24-479', BLS48: 'BLS48-556', BN254: 'BN254', BN254CX: 'BN254', FP256BN: 'BN256' };
const MILAGRO_CLASS: Record<string, string> = { BLS24: 'PAIR192', BLS48: 'PAIR256' };
const milagro: Rule = {
  id: 'java.milagro.pairing', version: 1, library: lib('org.miracl.milagro.amcl/milagro-crypto-java', 'maven'), apis: cross(Object.keys(MILAGRO_CURVES).map((c) => `${MILAGRO}.${c}.${MILAGRO_CLASS[c] ?? 'PAIR'}`), ['ate', 'ate2']),
  handle: (s) => pairing('pairing', MILAGRO_CURVES[s.api.split('.')[4]]),
};
export const JAVA_PAIRING: Rule[] = [jblst, milagro];
