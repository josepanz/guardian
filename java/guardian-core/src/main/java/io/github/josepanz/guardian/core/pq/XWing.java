package io.github.josepanz.guardian.core.pq;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.crypto.Bytes;
import java.security.SecureRandom;
import java.util.Arrays;
import org.bouncycastle.crypto.agreement.X25519Agreement;
import org.bouncycastle.crypto.digests.SHA3Digest;
import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.X25519PublicKeyParameters;

/**
 * X-Wing KEM (draft-connolly-cfrg-xwing-kem-11): X25519 + ML-KEM-768 con el combinador publicado.
 * No se inventa nada: es la construcción del draft, verificada con sus vectores
 * (spec/vectors/pq/xwing.json).
 */
public final class XWing {

  /** Largo de la semilla (clave privada). */
  public static final int SEED_LENGTH = 32;

  /** Largo de la clave pública. */
  public static final int PUBLIC_KEY_LENGTH = 1216;

  /** Largo del ciphertext. */
  public static final int CIPHERTEXT_LENGTH = 1120;

  static final int ESEED_LENGTH = 64;
  private static final int MLKEM_EK = 1184;
  private static final int MLKEM_CT = 1088;

  /** XWingLabel = "\./" "/^\" (6 bytes ASCII, {@code 5c2e2f2f5e5c}). */
  private static final byte[] LABEL = {0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c};

  private static final SecureRandom RANDOM = new SecureRandom();

  private XWing() {}

  /** Resultado de encapsular. */
  public static final class Encapsulation {
    private final byte[] sharedSecret;
    private final byte[] ciphertext;

    Encapsulation(byte[] sharedSecret, byte[] ciphertext) {
      this.sharedSecret = sharedSecret;
      this.ciphertext = ciphertext;
    }

    /**
     * Secreto compartido de 32 bytes. El llamador debe borrarlo.
     *
     * @return copia
     */
    public byte[] sharedSecret() {
      return sharedSecret.clone();
    }

    /**
     * Ciphertext de 1120 bytes.
     *
     * @return copia
     */
    public byte[] ciphertext() {
      return ciphertext.clone();
    }

    @Override
    public String toString() {
      return "XWing.Encapsulation[sharedSecret=***]";
    }
  }

  private static final class Expanded {
    final byte[] dkM;
    final byte[] skX;
    final byte[] pkM;
    final byte[] pkX;

    Expanded(byte[] dkM, byte[] skX, byte[] pkM, byte[] pkX) {
      this.dkM = dkM;
      this.skX = skX;
      this.pkM = pkM;
      this.pkX = pkX;
    }

    void wipe() {
      Bytes.wipe(dkM);
      Bytes.wipe(skX);
    }
  }

  private static Expanded expand(byte[] seed) {
    if (seed.length != SEED_LENGTH) {
      throw new GuardianException("BAD_KEY_LENGTH");
    }
    byte[] ex = new byte[96];
    SHAKEDigest shake = new SHAKEDigest(256);
    shake.update(seed, 0, seed.length);
    shake.doFinal(ex, 0, ex.length);
    try {
      MlKem.KeyPair kp = MlKem.keygen("ML-KEM-768", Arrays.copyOfRange(ex, 0, 64));
      byte[] skX = Arrays.copyOfRange(ex, 64, 96);
      return new Expanded(kp.decapsulationKey(), skX, kp.encapsulationKey(), x25519Public(skX));
    } finally {
      Bytes.wipe(ex);
    }
  }

  private static byte[] x25519Public(byte[] sk) {
    return new X25519PrivateKeyParameters(sk, 0).generatePublicKey().getEncoded();
  }

  private static byte[] x25519(byte[] sk, byte[] pk) {
    X25519Agreement agreement = new X25519Agreement();
    agreement.init(new X25519PrivateKeyParameters(sk, 0));
    byte[] out = new byte[32];
    try {
      agreement.calculateAgreement(new X25519PublicKeyParameters(pk, 0), out, 0);
    } catch (RuntimeException e) {
      // BouncyCastle rechaza los puntos de orden bajo (resultado todo ceros)
      throw new GuardianException("DECRYPT_FAILED");
    }
    return out;
  }

  private static byte[] combiner(byte[] ssM, byte[] ssX, byte[] ctX, byte[] pkX) {
    SHA3Digest d = new SHA3Digest(256);
    byte[][] parts = {ssM, ssX, ctX, pkX, LABEL};
    for (byte[] part : parts) {
      d.update(part, 0, part.length);
    }
    byte[] out = new byte[32];
    d.doFinal(out, 0);
    return out;
  }

  /**
   * Clave pública (1216 bytes) a partir de la semilla de 32 bytes.
   *
   * @param seed semilla
   * @return {@code pk_M ‖ pk_X}
   * @throws GuardianException {@code BAD_KEY_LENGTH}
   */
  public static byte[] publicKey(byte[] seed) {
    Expanded e = expand(seed);
    try {
      byte[] pk = new byte[PUBLIC_KEY_LENGTH];
      System.arraycopy(e.pkM, 0, pk, 0, MLKEM_EK);
      System.arraycopy(e.pkX, 0, pk, MLKEM_EK, 32);
      return pk;
    } finally {
      e.wipe();
    }
  }

  /** Encapsulación con {@code eseed} de 64 bytes inyectada: solo para vectores. */
  static Encapsulation encapsulateDerand(byte[] pk, byte[] eseed) {
    if (pk.length != PUBLIC_KEY_LENGTH) {
      throw new GuardianException("BAD_KEY_LENGTH");
    }
    if (eseed.length != ESEED_LENGTH) {
      throw new GuardianException("BAD_SEED_LENGTH");
    }
    byte[] pkM = Arrays.copyOfRange(pk, 0, MLKEM_EK);
    byte[] pkX = Arrays.copyOfRange(pk, MLKEM_EK, PUBLIC_KEY_LENGTH);
    byte[] ekX = Arrays.copyOfRange(eseed, 32, 64);
    byte[] ctX = x25519Public(ekX);
    byte[] ssX = x25519(ekX, pkX);
    MlKem.Encapsulation m = MlKem.encapsDerand("ML-KEM-768", pkM, Arrays.copyOfRange(eseed, 0, 32));
    byte[] ssM = m.sharedSecret();
    try {
      byte[] ss = combiner(ssM, ssX, ctX, pkX);
      byte[] ct = new byte[CIPHERTEXT_LENGTH];
      System.arraycopy(m.ciphertext(), 0, ct, 0, MLKEM_CT);
      System.arraycopy(ctX, 0, ct, MLKEM_CT, 32);
      return new Encapsulation(ss, ct);
    } finally {
      Bytes.wipe(ssX);
      Bytes.wipe(ssM);
      Bytes.wipe(ekX);
    }
  }

  /**
   * Encapsula con 64 bytes de CSPRNG.
   *
   * @param pk clave pública de 1216 bytes
   * @return secreto compartido y ciphertext
   * @throws GuardianException {@code BAD_KEY_LENGTH}
   */
  public static Encapsulation encapsulate(byte[] pk) {
    byte[] eseed = new byte[ESEED_LENGTH];
    RANDOM.nextBytes(eseed);
    try {
      return encapsulateDerand(pk, eseed);
    } finally {
      Bytes.wipe(eseed);
    }
  }

  /**
   * Decapsula con la semilla de 32 bytes.
   *
   * @param ciphertext ciphertext de 1120 bytes
   * @param seed semilla privada
   * @return secreto compartido de 32 bytes
   * @throws GuardianException {@code BAD_CIPHERTEXT_LENGTH}, {@code BAD_KEY_LENGTH} o {@code
   *     DECRYPT_FAILED}
   */
  public static byte[] decapsulate(byte[] ciphertext, byte[] seed) {
    if (ciphertext.length != CIPHERTEXT_LENGTH) {
      throw new GuardianException("BAD_CIPHERTEXT_LENGTH");
    }
    Expanded e = expand(seed);
    byte[] ssM = null;
    byte[] ssX = null;
    try {
      byte[] ctM = Arrays.copyOfRange(ciphertext, 0, MLKEM_CT);
      byte[] ctX = Arrays.copyOfRange(ciphertext, MLKEM_CT, CIPHERTEXT_LENGTH);
      ssM = MlKem.decaps("ML-KEM-768", e.dkM, ctM);
      ssX = x25519(e.skX, ctX);
      return combiner(ssM, ssX, ctX, e.pkX);
    } finally {
      Bytes.wipe(ssM);
      Bytes.wipe(ssX);
      e.wipe();
    }
  }
}
