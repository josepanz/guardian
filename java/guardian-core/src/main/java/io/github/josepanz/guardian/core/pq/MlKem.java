package io.github.josepanz.guardian.core.pq;

import io.github.josepanz.guardian.core.GuardianException;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.kems.MLKEMExtractor;
import org.bouncycastle.crypto.kems.MLKEMGenerator;
import org.bouncycastle.crypto.params.MLKEMParameters;
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters;

/**
 * ML-KEM (FIPS 203) sobre BouncyCastle: ML-KEM-768 (lo usa X-Wing) y ML-KEM-1024 (perfil {@code
 * pq}). Las variantes con aleatoriedad inyectada son de uso interno (vectores).
 */
public final class MlKem {

  private MlKem() {}

  /** Par {@code (ek, dk)} de ML-KEM. */
  public static final class KeyPair {
    private final byte[] encapsulationKey;
    private final byte[] decapsulationKey;

    KeyPair(byte[] encapsulationKey, byte[] decapsulationKey) {
      this.encapsulationKey = encapsulationKey;
      this.decapsulationKey = decapsulationKey;
    }

    /**
     * Clave de encapsulación (pública).
     *
     * @return copia de {@code ek}
     */
    public byte[] encapsulationKey() {
      return encapsulationKey.clone();
    }

    /**
     * Clave de decapsulación expandida. El llamador debe borrarla.
     *
     * @return copia de {@code dk}
     */
    public byte[] decapsulationKey() {
      return decapsulationKey.clone();
    }

    @Override
    public String toString() {
      return "MlKem.KeyPair[dk=***]";
    }
  }

  /** Resultado de encapsular: ciphertext y secreto compartido. */
  public static final class Encapsulation {
    private final byte[] ciphertext;
    private final byte[] sharedSecret;

    Encapsulation(byte[] ciphertext, byte[] sharedSecret) {
      this.ciphertext = ciphertext;
      this.sharedSecret = sharedSecret;
    }

    /**
     * Ciphertext del KEM.
     *
     * @return copia
     */
    public byte[] ciphertext() {
      return ciphertext.clone();
    }

    /**
     * Secreto compartido de 32 bytes. El llamador debe borrarlo.
     *
     * @return copia
     */
    public byte[] sharedSecret() {
      return sharedSecret.clone();
    }

    @Override
    public String toString() {
      return "MlKem.Encapsulation[sharedSecret=***]";
    }
  }

  static MLKEMParameters params(String param) {
    if ("ML-KEM-768".equals(param)) {
      return MLKEMParameters.ml_kem_768;
    }
    if ("ML-KEM-1024".equals(param)) {
      return MLKEMParameters.ml_kem_1024;
    }
    throw new GuardianException("UNKNOWN_PARAMETER_SET");
  }

  /**
   * Deriva el par de claves de la semilla {@code d ‖ z}.
   *
   * @param param {@code ML-KEM-768} o {@code ML-KEM-1024}
   * @param seed 64 bytes
   * @return el par
   * @throws GuardianException {@code UNKNOWN_PARAMETER_SET} o {@code BAD_KEY_LENGTH}
   */
  public static KeyPair keygen(String param, byte[] seed) {
    MLKEMParameters p = params(param);
    if (seed.length != 64) {
      throw new GuardianException("BAD_KEY_LENGTH");
    }
    MLKEMPrivateKeyParameters sk =
        new MLKEMPrivateKeyParameters(p, seed)
            .withPreferredFormat(MLKEMPrivateKeyParameters.EXPANDED_KEY);
    return new KeyPair(sk.getPublicKeyParameters().getEncoded(), sk.getEncoded());
  }

  /** Encapsulación con {@code m} de 32 bytes inyectado: solo para vectores. */
  static Encapsulation encapsDerand(String param, byte[] ek, byte[] m) {
    MLKEMParameters p = params(param);
    if (m.length != 32) {
      throw new GuardianException("BAD_SEED_LENGTH");
    }
    try {
      SecretWithEncapsulation r =
          MLKEMGenerator.internalGenerateEncapsulated(new MLKEMPublicKeyParameters(p, ek), m);
      return new Encapsulation(r.getEncapsulation(), r.getSecret());
    } catch (RuntimeException e) {
      throw new GuardianException("BAD_KEY", "clave de encapsulación inválida", e);
    }
  }

  /**
   * Encapsula con 32 bytes de CSPRNG.
   *
   * @param param {@code ML-KEM-768} o {@code ML-KEM-1024}
   * @param ek clave de encapsulación
   * @return ciphertext y secreto compartido
   * @throws GuardianException {@code BAD_KEY} si {@code ek} es inválida
   */
  public static Encapsulation encaps(String param, byte[] ek) {
    MLKEMParameters p = params(param);
    try {
      SecretWithEncapsulation r =
          new MLKEMGenerator(PqBackend.random())
              .generateEncapsulated(new MLKEMPublicKeyParameters(p, ek));
      return new Encapsulation(r.getEncapsulation(), r.getSecret());
    } catch (RuntimeException e) {
      throw new GuardianException("BAD_KEY", "clave de encapsulación inválida", e);
    }
  }

  /**
   * Decapsula (con rechazo implícito: un ciphertext alterado produce un secreto pseudoaleatorio).
   *
   * @param param {@code ML-KEM-768} o {@code ML-KEM-1024}
   * @param dk clave de decapsulación expandida
   * @param ciphertext ciphertext
   * @return secreto compartido de 32 bytes
   * @throws GuardianException {@code BAD_CIPHERTEXT} si los largos no cuadran
   */
  public static byte[] decaps(String param, byte[] dk, byte[] ciphertext) {
    MLKEMParameters p = params(param);
    try {
      return new MLKEMExtractor(new MLKEMPrivateKeyParameters(p, dk)).extractSecret(ciphertext);
    } catch (RuntimeException e) {
      throw new GuardianException("BAD_CIPHERTEXT", "decapsulación inválida", e);
    }
  }
}
