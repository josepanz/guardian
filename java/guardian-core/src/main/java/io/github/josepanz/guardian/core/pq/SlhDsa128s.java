package io.github.josepanz.guardian.core.pq;

import io.github.josepanz.guardian.core.GuardianException;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.CipherParameters;
import org.bouncycastle.crypto.params.ParametersWithContext;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAKeyPairGenerator;
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAParameters;
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAPublicKeyParameters;
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSASigner;

/**
 * SLH-DSA-SHA2-128s (FIPS 205): firma de larga vida (raíz de confianza, releases); spec/PQ-PROFILES
 * §2. Firmas de 7856 bytes y firmar es lento: no se usa para tokens. Modo puro con contexto (FIPS
 * 205 §10.2); BouncyCastle arma {@code M'} a partir de {@code ParametersWithContext}.
 */
public final class SlhDsa128s {

  /** Largo de la semilla {@code skSeed ‖ skPrf ‖ pkSeed}. */
  public static final int SEED_LENGTH = 48;

  /** Largo de la clave pública. */
  public static final int PUBLIC_KEY_LENGTH = 32;

  /** Largo de la clave secreta. */
  public static final int SECRET_KEY_LENGTH = 64;

  /** Largo de la firma. */
  public static final int SIGNATURE_LENGTH = 7856;

  private static final SLHDSAParameters PARAMS = SLHDSAParameters.sha2_128s;

  private SlhDsa128s() {}

  /** Par de claves SLH-DSA. */
  public static final class KeyPair {
    private final byte[] publicKey;
    private final byte[] secretKey;

    KeyPair(byte[] publicKey, byte[] secretKey) {
      this.publicKey = publicKey;
      this.secretKey = secretKey;
    }

    /**
     * Clave pública de 32 bytes.
     *
     * @return copia
     */
    public byte[] publicKey() {
      return publicKey.clone();
    }

    /**
     * Clave secreta de 64 bytes. El llamador debe borrarla.
     *
     * @return copia
     */
    public byte[] secretKey() {
      return secretKey.clone();
    }

    @Override
    public String toString() {
      return "SlhDsa128s.KeyPair[secretKey=***]";
    }
  }

  /**
   * Deriva el par de la semilla {@code skSeed ‖ skPrf ‖ pkSeed}.
   *
   * @param seed 48 bytes
   * @return el par
   * @throws GuardianException {@code BAD_KEY_LENGTH}
   */
  public static KeyPair keygen(byte[] seed) {
    if (seed.length != SEED_LENGTH) {
      throw new GuardianException("BAD_KEY_LENGTH");
    }
    SLHDSAKeyPairGenerator g = new SLHDSAKeyPairGenerator();
    g.init(new SLHDSAKeyGenerationParameters(new PqBackend.FixedRandom(seed), PARAMS));
    AsymmetricCipherKeyPair kp = g.generateKeyPair();
    return new KeyPair(
        ((SLHDSAPublicKeyParameters) kp.getPublic()).getEncoded(),
        ((SLHDSAPrivateKeyParameters) kp.getPrivate()).getEncoded());
  }

  /** Firma con {@code deterministic} solo para vectores. */
  static byte[] signWith(byte[] secretKey, byte[] message, byte[] context, boolean deterministic) {
    if (secretKey.length != SECRET_KEY_LENGTH) {
      throw new GuardianException("BAD_KEY_LENGTH");
    }
    if (context.length > 255) {
      throw new GuardianException("INVALID_CONTEXT");
    }
    CipherParameters params = new SLHDSAPrivateKeyParameters(PARAMS, secretKey);
    if (!deterministic) {
      params = new ParametersWithRandom(params, PqBackend.random());
    }
    SLHDSASigner signer = new SLHDSASigner();
    signer.init(true, new ParametersWithContext(params, context));
    return signer.generateSignature(message);
  }

  /**
   * Firma aleatoria (hedged), modo puro.
   *
   * @param secretKey clave secreta de 64 bytes
   * @param message mensaje
   * @param context contexto de dominio (hasta 255 bytes)
   * @return firma de 7856 bytes
   */
  public static byte[] sign(byte[] secretKey, byte[] message, byte[] context) {
    return signWith(secretKey, message, context, false);
  }

  /**
   * Verifica una firma; largos o claves inválidos devuelven {@code false}.
   *
   * @param publicKey clave pública
   * @param message mensaje
   * @param signature firma
   * @param context contexto de dominio
   * @return {@code true} si es válida
   */
  public static boolean verify(byte[] publicKey, byte[] message, byte[] signature, byte[] context) {
    if (publicKey.length != PUBLIC_KEY_LENGTH
        || signature.length != SIGNATURE_LENGTH
        || context.length > 255) {
      return false;
    }
    try {
      SLHDSASigner signer = new SLHDSASigner();
      signer.init(
          false,
          new ParametersWithContext(new SLHDSAPublicKeyParameters(PARAMS, publicKey), context));
      return signer.verifySignature(message, signature);
    } catch (RuntimeException e) {
      return false;
    }
  }
}
