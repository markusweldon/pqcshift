import hashlib
import hmac
import os
import ssl

import jwt
from jose import jwt as jose_jwt
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, x25519, padding, dh, dsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.fernet import Fernet
from Crypto.Cipher import AES, DES, PKCS1_OAEP
from Crypto.PublicKey import RSA as CryptoRSA
from Crypto.Hash import SHA256, MD5
from Crypto.Signature import pkcs1_15
from Crypto.Protocol.KDF import PBKDF2

# hashlib
h1 = hashlib.md5(b"x")  # pqs: MD5 integrity
h2 = hashlib.sha1(b"x", usedforsecurity=False)  # pqs: SHA-1 non-security
h3 = hashlib.sha256(b"x")  # pqs: SHA-256 integrity
h4 = hashlib.new("sha3_256")  # pqs: SHA3-256 integrity
h5 = hashlib.pbkdf2_hmac("sha256", b"pw", b"salt", 1000)  # pqs: PBKDF2 key-derivation iterations=1000
h6 = hashlib.scrypt(b"pw", salt=b"salt", n=2**14, r=8, p=1)  # pqs: scrypt key-derivation
m1 = hmac.new(b"k", b"x", hashlib.sha256)  # pqs: HMAC integrity hash=SHA-256

# cryptography
k1 = rsa.generate_private_key(public_exponent=65537, key_size=2048)  # pqs: RSA unknown keySize=2048
k2 = ec.generate_private_key(ec.SECP256R1())  # pqs: EC unknown curve=P-256
k3 = ed25519.Ed25519PrivateKey.generate()  # pqs: Ed25519 authentication
k4 = x25519.X25519PrivateKey.generate()  # pqs: X25519 key-establishment
sig = k1.sign(b"x", padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())  # pqs: RSA authentication padding=pss
ct = k1.public_key().encrypt(b"x", padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))  # pqs: RSA data-encryption padding=oaep
c1 = Cipher(algorithms.AES(os.urandom(32)), modes.GCM(os.urandom(12)))  # pqs: AES data-encryption keySize=256 mode=gcm
c2 = Cipher(algorithms.AES(os.urandom(16)), modes.ECB())  # pqs: AES data-encryption keySize=128 mode=ecb
a1 = AESGCM(AESGCM.generate_key(bit_length=256))  # pqs: AES data-encryption mode=gcm
a2 = ChaCha20Poly1305(ChaCha20Poly1305.generate_key())  # pqs: ChaCha20-Poly1305 data-encryption
d1 = hashes.Hash(hashes.SHA1())  # pqs: SHA-1 integrity
f1 = Fernet(Fernet.generate_key())  # pqs: Fernet data-encryption
kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=b"salt", iterations=1_200_000)  # pqs: PBKDF2 key-derivation iterations=1200000
hk = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"x")  # pqs: HKDF key-derivation hash=SHA-256

# PyCryptodome
p1 = CryptoRSA.generate(3072)  # pqs: RSA unknown keySize=3072
p2 = AES.new(os.urandom(16), AES.MODE_ECB)  # pqs: AES data-encryption mode=ecb
p3 = DES.new(b"8bytekey", DES.MODE_CBC)  # pqs: DES data-encryption mode=cbc
p4 = PKCS1_OAEP.new(p1)  # pqs: RSA data-encryption padding=oaep
p5 = pkcs1_15.new(p1).sign(SHA256.new(b"x"))  # pqs: RSA authentication padding=pkcs1v15; SHA-256 integrity
p6 = MD5.new(b"x")  # pqs: MD5 integrity
p7 = PBKDF2("pw", b"salt", 32)  # pqs: PBKDF2 key-derivation iterations=1000

# JWT
t1 = jwt.encode({"sub": 1}, "secret")  # pqs: HMAC authentication hash=SHA-256
t2 = jwt.encode({"sub": 1}, "key", algorithm="RS256")  # pqs: RSA authentication hash=SHA-256
t3 = jwt.decode("t", "key", algorithms=["ES256"])  # pqs: ECDSA authentication curve=P-256
t4 = jose_jwt.encode({"sub": 1}, "key", algorithm="HS512")  # pqs: HMAC authentication hash=SHA-512

# ssl
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)  # pqs: TLS transport-security
ctx.minimum_version = ssl.TLSVersion.TLSv1  # pqs: TLS transport-security tlsMinVersion=TLSv1
ctx.set_ecdh_curve("prime256v1")  # pqs: TLS transport-security

# Not cryptography
n1 = os.urandom(16)
n2 = "hashlib.md5()"
# hashlib.md5() in a comment
def n3(md5):
    return md5(b"x")


def hashed_host(salt, hostname):
    from hmac import HMAC
    from hashlib import sha1
    if salt is None:
        salt = os.urandom(sha1().digest_size)
    return HMAC(salt, hostname, sha1).digest()  # pqs: HMAC integrity hash=SHA-1


def hybrid(peer_x25519, peer_mlkem_bytes):
    from cryptography.hazmat.primitives.asymmetric import mlkem
    pub = mlkem.MLKEM768PublicKey.from_public_bytes(peer_mlkem_bytes)  # pqs: ML-KEM key-establishment parameterSet=ML-KEM-768
    shared, ct = pub.encapsulate()  # pqs: ML-KEM key-establishment parameterSet=ML-KEM-768
    sk = mlkem.MLKEM1024PrivateKey.generate()  # pqs: ML-KEM key-establishment parameterSet=ML-KEM-1024
    from cryptography.hazmat.primitives.asymmetric import mldsa
    signer = mldsa.MLDSA65PrivateKey.generate()  # pqs: ML-DSA authentication parameterSet=ML-DSA-65
    return signer.sign(b"x")  # pqs: ML-DSA authentication parameterSet=ML-DSA-65

try:
    from cryptography.hazmat.primitives.asymmetric import mlkem as optional_mlkem
except ImportError:
    optional_mlkem = None


def optional_pq():
    return optional_mlkem.MLKEM768PrivateKey.generate()  # pqs: ML-KEM key-establishment parameterSet=ML-KEM-768
