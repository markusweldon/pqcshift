import { bls12_381 as bls } from '@noble/curves/bls12-381.js';
import { bn254 } from '@noble/curves/bn254';
import * as old from '@noble/bls12-381';
import { SecretKey, verify } from '@chainsafe/blst';
import chainsafe from '@chainsafe/bls/herumi';
import wasm from 'bls-eth-wasm';
import { pairing } from 'mcl-wasm';
import * as snarkjs from 'snarkjs';

declare const m: any, k: any, p: any, s: any;

const long = bls.longSignatures;
export const a1 = long.sign(m, k); // pqs: BLS authentication curve=BLS12-381
export const a2 = bls.shortSignatures.verify(s, m, p); // pqs: BLS authentication curve=BLS12-381
export const a3 = bls.pairing(p, s); // pqs: Pairing unknown curve=BLS12-381
export const a4 = bn254.pairing(p, s); // pqs: Pairing unknown curve=BN254
export const a5 = bls.G1.Point.BASE.multiply(k);

export const b1 = await old.sign(m, k); // pqs: BLS authentication curve=BLS12-381
export const b2 = old.pairing(p, s); // pqs: Pairing unknown curve=BLS12-381

const sk = SecretKey.fromKeygen(k); // pqs: BLS authentication curve=BLS12-381
export const c1 = sk.sign(m); // pqs: BLS authentication curve=BLS12-381
export const c2 = verify(m, p, s); // pqs: BLS authentication curve=BLS12-381
export const c3 = chainsafe.verifyAggregate(p, m, s); // pqs: BLS authentication curve=BLS12-381

const sec = new wasm.SecretKey(); // pqs: BLS authentication
export const d1 = sec.sign(m); // pqs: BLS authentication
export const d2 = pairing(p, s); // pqs: Pairing unknown

export const e1 = await snarkjs.groth16.fullProve(m, 'c.wasm', 'c.zkey'); // pqs: Pairing unknown
export const e2 = await snarkjs.plonk.verify(k, p, s); // pqs: Pairing unknown

// Names alone are not evidence.
const local = { sign: (x: unknown) => x, pairing: (x: unknown) => x };
export const f1 = local.sign('bls12_381');
export const f2 = local.pairing('bn254');
