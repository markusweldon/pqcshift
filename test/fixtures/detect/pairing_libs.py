from py_ecc.bls import G2ProofOfPossession as bls_pop
from py_ecc.bn128 import G1, G2, multiply, pairing
from py_ecc import optimized_bls12_381 as opt
from blspy import PopSchemeMPL
from chia_rs import AugSchemeMPL


def signatures(sk, pk, msg, sig, seed):
    bls_pop.Sign(sk, msg)  # pqs: BLS authentication curve=BLS12-381
    bls_pop.FastAggregateVerify([pk], msg, sig)  # pqs: BLS authentication curve=BLS12-381
    PopSchemeMPL.key_gen(seed)  # pqs: BLS authentication curve=BLS12-381
    AugSchemeMPL.verify(pk, msg, sig)  # pqs: BLS authentication curve=BLS12-381


def pairings(p, q):
    pairing(multiply(G2, 2), G1)  # pqs: Pairing unknown curve=BN254
    opt.pairing(q, p)  # pqs: Pairing unknown curve=BLS12-381


def not_crypto(shoes):
    def pairing(a, b):
        return a, b
    return pairing(shoes[0], shoes[1])
