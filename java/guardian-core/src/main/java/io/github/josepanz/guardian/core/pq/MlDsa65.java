package io.github.josepanz.guardian.core.pq;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.crypto.Bytes;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.CipherParameters;
import org.bouncycastle.crypto.CryptoException;
import org.bouncycastle.crypto.params.ParametersWithContext;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyPairGenerator;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPublicKeyParameters;
import org.bouncycastle.pqc.crypto.mldsa.MLDSASigner;

/**
 * ML-DSA-65 (FIPS 204) sobre BouncyCastle, modo puro con contexto (spec/PQ-PROFILES §9). Las firmas
 * son aleatorias (hedged) por defecto: nunca se comparan bytes de una firma de producción; solo la
 * variante determinista (uso interno, vectores) se compara byte a byte.
 */
public final class MlDsa65 {

  /** Largo de la semilla (la "clave privada" de guardian y del JWK AKP). */
  public static final int SEED_LENGTH = 32;

  /** Largo de la clave pública. */
  public static final int PUBLIC_KEY_LENGTH = 1952;

  /** Largo de la clave secreta expandida. */
  public static final int SECRET_KEY_LENGTH = 4032;

  /** Largo de la firma. */
  public static final int SIGNATURE_LENGTH = 3309;

  private static final byte[] NO_CONTEXT = new byte[0];

  private MlDsa65() {}

  /** Par de claves derivado de una semilla. */
  public static final class KeyPair {
    private final byte[] publicKey;
    private final byte[] secretKey;

    KeyPair(byte[] publicKey, byte[] secretKey) {
      this.publicKey = publicKey;
      this.secretKey = secretKey;
    }

    /**
     * Clave pública.
     *
     * @return copia
     */
    public byte[] publicKey() {
      return publicKey.clone();
    }

    /**
     * Clave secreta expandida de 4032 bytes. El llamador debe borrarla.
     *
     * @return copia
     */
    public byte[] secretKey() {
      return secretKey.clone();
    }

    @Override
    public String toString() {
      return "MlDsa65.KeyPair[secretKey=***]";
    }
  }

  /**
   * Deriva el par de claves de la semilla de 32 bytes ({@code ML-DSA.KeyGen_internal}).
   *
   * @param seed semilla
   * @return el par
   * @throws GuardianException {@code BAD_KEY_LENGTH}
   */
  public static KeyPair keyPairFromSeed(byte[] seed) {
    if (seed.length != SEED_LENGTH) {
      throw new GuardianException("BAD_KEY_LENGTH");
    }
    MLDSAKeyPairGenerator g = new MLDSAKeyPairGenerator();
    g.init(
        new MLDSAKeyGenerationParameters(
            new PqBackend.FixedRandom(seed), MLDSAParameters.ml_dsa_65));
    AsymmetricCipherKeyPair kp = g.generateKeyPair();
    return new KeyPair(
        ((MLDSAPublicKeyParameters) kp.getPublic()).getEncoded(),
        ((MLDSAPrivateKeyParameters) kp.getPrivate()).getEncoded());
  }

  /**
   * Semilla nueva de CSPRNG.
   *
   * @return 32 bytes
   */
  public static byte[] generateSeed() {
    byte[] seed = new byte[SEED_LENGTH];
    PqBackend.random().nextBytes(seed);
    return seed;
  }

  /** Firma con la clave expandida; {@code deterministic} es solo para vectores. */
  static byte[] signWithSecretKey(
      byte[] secretKey, byte[] message, byte[] context, boolean deterministic) {
    if (secretKey.length != SECRET_KEY_LENGTH) {
      throw new GuardianException("BAD_KEY_LENGTH");
    }
    if (context.length > 255) {
      throw new GuardianException("INVALID_CONTEXT");
    }
    CipherParameters params = new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_65, secretKey);
    if (!deterministic) {
      params = new ParametersWithRandom(params, PqBackend.random());
    }
    params = new ParametersWithContext(params, context);
    MLDSASigner signer = new MLDSASigner();
    signer.init(true, params);
    signer.update(message, 0, message.length);
    try {
      return signer.generateSignature();
    } catch (CryptoException e) {
      throw new GuardianException("CRYPTO_FAILURE", "firma ML-DSA falló", e);
    }
  }

  private static byte[] signFromSeed(
      byte[] seed, byte[] message, byte[] context, boolean deterministic) {
    byte[] sk = keyPairFromSeed(seed).secretKey;
    try {
      return signWithSecretKey(sk, message, context, deterministic);
    } finally {
      Bytes.wipe(sk);
    }
  }

  /**
   * Firma aleatoria (hedged) a partir de la semilla, con contexto FIPS 204 opcional.
   *
   * @param seed semilla de 32 bytes
   * @param message mensaje
   * @param context contexto de dominio (hasta 255 bytes; vacío para JOSE)
   * @return firma de 3309 bytes
   */
  public static byte[] sign(byte[] seed, byte[] message, byte[] context) {
    return signFromSeed(seed, message, context, false);
  }

  /**
   * Firma aleatoria con contexto vacío.
   *
   * @param seed semilla de 32 bytes
   * @param message mensaje
   * @return firma
   */
  public static byte[] sign(byte[] seed, byte[] message) {
    return sign(seed, message, NO_CONTEXT);
  }

  /**
   * Variante determinista de FIPS 204 ({@code rnd = 0^32}). Existe para los vectores y para
   * comparar bytes en pruebas; en producción se usa {@link #sign(byte[], byte[], byte[])}
   * (aleatoria), porque la determinista es más débil frente a ataques por fallas.
   *
   * @param seed semilla de 32 bytes
   * @param message mensaje
   * @param context contexto de dominio
   * @return firma de 3309 bytes, idéntica en cada llamada
   */
  public static byte[] signDeterministic(byte[] seed, byte[] message, byte[] context) {
    return signFromSeed(seed, message, context, true);
  }

  /**
   * Verifica una firma. Largos o claves inválidos devuelven {@code false}, nunca una excepción.
   *
   * @param publicKey clave pública de 1952 bytes
   * @param message mensaje
   * @param signature firma de 3309 bytes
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
      MLDSASigner signer = new MLDSASigner();
      signer.init(
          false,
          new ParametersWithContext(
              new MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65, publicKey), context));
      signer.update(message, 0, message.length);
      return signer.verifySignature(signature);
    } catch (RuntimeException e) {
      return false;
    }
  }

  /**
   * Verifica con contexto vacío (JOSE).
   *
   * @param publicKey clave pública
   * @param message mensaje
   * @param signature firma
   * @return {@code true} si es válida
   */
  public static boolean verify(byte[] publicKey, byte[] message, byte[] signature) {
    return verify(publicKey, message, signature, NO_CONTEXT);
  }
}
