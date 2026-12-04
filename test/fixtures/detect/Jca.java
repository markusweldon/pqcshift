package example.crypto;

import java.security.*;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.NamedParameterSpec;
import javax.crypto.Cipher;
import javax.crypto.KEM;
import javax.crypto.KeyAgreement;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.engines.RSAEngine;
import org.bouncycastle.crypto.encodings.OAEPEncoding;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.modes.GCMBlockCipher;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator;
import com.auth0.jwt.algorithms.Algorithm;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;

public class Jca {
  private static final String KEY_ALG = "RSA";
  private static final int BITS = 1024 * 2;
  private static final String TRANSFORM = "AES/" + "CBC/PKCS5Padding";
  private String mutable = "MD5";

  void keys() throws Exception {
    KeyPairGenerator rsa = KeyPairGenerator.getInstance(KEY_ALG); // pqs: RSA unknown keySize=2048
    rsa.initialize(BITS);
    KeyPairGenerator ec = KeyPairGenerator.getInstance("EC"); // pqs: EC unknown curve=P-384
    ec.initialize(new ECGenParameterSpec("secp384r1"));
    KeyPairGenerator kem = KeyPairGenerator.getInstance("ML-KEM"); // pqs: ML-KEM key-establishment parameterSet=ML-KEM-768
    kem.initialize(NamedParameterSpec.ML_KEM_768);
    KeyPairGenerator.getInstance("Ed25519"); // pqs: Ed25519 authentication
    KeyPairGenerator.getInstance("X25519"); // pqs: X25519 key-establishment
    KeyFactory.getInstance("RSA"); // pqs: RSA unknown
  }

  void sign(PrivateKey priv, PublicKey pub) throws Exception {
    Signature s = Signature.getInstance("SHA256withRSA"); // pqs: RSA authentication hash=SHA-256 padding=pkcs1v15
    s.initSign(priv);
    Signature v = Signature.getInstance("SHA1withECDSA"); // pqs: ECDSA authentication hash=SHA-1
    v.initVerify(pub);
    Signature.getInstance("RSASSA-PSS"); // pqs: RSA authentication padding=pss
    Signature.getInstance("ML-DSA-65"); // pqs: ML-DSA authentication parameterSet=ML-DSA-65
  }

  void ciphers(Key key) throws Exception {
    Cipher.getInstance("AES"); // pqs: AES data-encryption mode=ecb
    javax.crypto.Cipher.getInstance("AES/GCM/NoPadding"); // pqs: AES data-encryption mode=gcm
    Cipher.getInstance(TRANSFORM); // pqs: AES data-encryption mode=cbc
    Cipher.getInstance("DESede/CBC/PKCS5Padding"); // pqs: 3DES data-encryption mode=cbc
    Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"); // pqs: RSA data-encryption padding=oaep hash=SHA-256
    Cipher wrap = Cipher.getInstance("RSA/ECB/PKCS1Padding"); // pqs: RSA key-establishment padding=pkcs1v15
    wrap.init(Cipher.WRAP_MODE, key);
    Cipher.getInstance("PBEWithMD5AndDES"); // pqs: DES data-encryption hash=MD5
    Cipher.getInstance(mutable); // pqs: ? data-encryption
    Cipher.getInstance("ChaCha20-Poly1305"); // pqs: ChaCha20-Poly1305 data-encryption
  }

  void agreement() throws Exception {
    KeyAgreement.getInstance("ECDH"); // pqs: ECDH key-establishment
    KeyAgreement.getInstance("X25519"); // pqs: X25519 key-establishment
    KEM.getInstance("ML-KEM-1024"); // pqs: ML-KEM key-establishment parameterSet=ML-KEM-1024
  }

  void digests() throws Exception {
    MessageDigest.getInstance("MD5"); // pqs: MD5 integrity
    MessageDigest.getInstance("SHA"); // pqs: SHA-1 integrity
    MessageDigest.getInstance("SHA-512/256"); // pqs: SHA-512/256 integrity
    Mac.getInstance("HmacSHA256"); // pqs: HMAC integrity hash=SHA-256
    KeyGenerator aes = KeyGenerator.getInstance("AES"); // pqs: AES data-encryption keySize=128
    aes.init(128);
    SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1"); // pqs: PBKDF2 key-derivation hash=SHA-1
  }

  void tls(SSLParameters params) throws Exception {
    SSLContext.getInstance("TLSv1"); // pqs: TLS transport-security tlsMinVersion=TLSv1
    SSLContext.getInstance("TLS"); // pqs: TLS transport-security
    params.setProtocols(new String[] {"TLSv1.2", "TLSv1.3"}); // pqs: TLS transport-security tlsMinVersion=TLSv1.2
    params.setNamedGroups(new String[] {"X25519MLKEM768", "x25519"}); // pqs: X25519MLKEM768 transport-security
    System.setProperty("jdk.tls.namedGroups", "secp256r1,x25519"); // pqs: TLS transport-security parameterSet=classical-groups
    System.setProperty("user.timezone", "UTC");
  }

  void bouncyCastle() {
    new GCMBlockCipher(new AESEngine()); // pqs: AES data-encryption mode=gcm
    new OAEPEncoding(new RSAEngine()); // pqs: RSA data-encryption padding=oaep
    new HMac(new SHA256Digest()); // pqs: HMAC integrity hash=SHA-256
    new MLKEMKeyPairGenerator(); // pqs: ML-KEM key-establishment
  }

  void jwt(Key key) {
    Algorithm.RSA256(null, null); // pqs: RSA authentication hash=SHA-256
    Jwts.builder().setSubject("me").signWith(SignatureAlgorithm.HS256, key); // pqs: HMAC authentication hash=SHA-256
    Jwts.builder().signWith(key);
  }

  void notCrypto() {
    String md5 = "MD5";
    Object o = new Object();
    java.util.List<String> l = java.util.List.of("RSA");
    mutable = "SHA-256";
  }
}
