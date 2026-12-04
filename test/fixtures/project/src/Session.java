package app;

import java.security.PrivateKey;
import java.security.PublicKey;
import javax.crypto.KeyAgreement;

public class Session {
  public byte[] agree(PrivateKey mine, PublicKey peer) throws Exception {
    KeyAgreement ka = KeyAgreement.getInstance("ECDH");
    ka.init(mine);
    ka.doPhase(peer, true);
    return ka.generateSecret();
  }
}
