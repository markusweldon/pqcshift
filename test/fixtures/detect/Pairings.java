import org.apache.milagro.amcl.BLS381.PAIR;
import org.apache.milagro.amcl.BLS381.ECP;
import org.apache.milagro.amcl.BLS381.ECP2;
import supranational.blst.P1_Affine;
import supranational.blst.P2;
import supranational.blst.P2_Affine;
import supranational.blst.SecretKey;

class Pairings {
  void sign(byte[] ikm, byte[] msg, String dst) {
    SecretKey sk = new SecretKey();
    sk.keygen(ikm); // pqs: BLS authentication curve=BLS12-381
    P2 sig = new P2();
    sig.hash_to(msg, dst).sign_with(sk); // pqs: BLS authentication curve=BLS12-381
  }

  void verify(byte[] encoded, P1_Affine pk, byte[] msg, String dst) {
    P2_Affine sig = new P2_Affine(encoded);
    sig.core_verify(pk, true, msg, dst); // pqs: BLS authentication curve=BLS12-381
  }

  void pair(ECP2 q, ECP p) {
    PAIR.fexp(PAIR.ate(q, p)); // pqs: Pairing unknown curve=BLS12-381
  }
}
