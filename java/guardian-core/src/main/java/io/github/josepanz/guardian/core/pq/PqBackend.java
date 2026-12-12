package io.github.josepanz.guardian.core.pq;

import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.Signature;

/**
 * Backend post-cuántico (spec/PQ-PROFILES §10). Patrón: strategy con detección en runtime. Todo se
 * ejecuta sobre BouncyCastle (API liviana, Java 8+); el soporte nativo del JDK (JEP 496 y 497, JDK
 * 24 o superior) se detecta, pero no cambia los bytes y hoy no se usa: las operaciones con semilla
 * y aleatoriedad inyectada (vectores, JWK AKP) siguen yendo por BouncyCastle.
 */
public final class PqBackend {

  private static final SecureRandom RANDOM = new SecureRandom();

  private PqBackend() {}

  /** Soporte nativo del JDK en ejecución. */
  public static final class NativeSupport {
    private final boolean mlKem;
    private final boolean mlDsa;

    NativeSupport(boolean mlKem, boolean mlDsa) {
      this.mlKem = mlKem;
      this.mlDsa = mlDsa;
    }

    /**
     * ¿El JDK trae ML-KEM?
     *
     * @return {@code true} desde JDK 24
     */
    public boolean mlKem() {
      return mlKem;
    }

    /**
     * ¿El JDK trae ML-DSA?
     *
     * @return {@code true} desde JDK 24
     */
    public boolean mlDsa() {
      return mlDsa;
    }
  }

  /**
   * Sondea el JDK: pide los algoritmos por nombre al JCA (sin APIs posteriores a Java 8), de modo
   * que en JDK 8 a 21 responde {@code false} y en JDK 24 o superior {@code true}.
   *
   * @return soporte nativo detectado
   */
  public static NativeSupport detectNative() {
    boolean kem = has("KeyPairGenerator", "ML-KEM-768") && has("KeyPairGenerator", "ML-KEM-1024");
    boolean dsa = has("Signature", "ML-DSA-65");
    return new NativeSupport(kem, dsa);
  }

  private static boolean has(String type, String algorithm) {
    try {
      if ("Signature".equals(type)) {
        Signature.getInstance(algorithm);
      } else {
        KeyPairGenerator.getInstance(algorithm);
      }
      return true;
    } catch (NoSuchAlgorithmException e) {
      return false;
    }
  }

  static SecureRandom random() {
    return RANDOM;
  }

  /** SecureRandom que devuelve bytes fijos: solo para derivar claves desde una semilla. */
  static final class FixedRandom extends SecureRandom {
    private static final long serialVersionUID = 1L;
    private final byte[] data;
    private int pos;

    FixedRandom(byte[] data) {
      this.data = data.clone();
    }

    @Override
    public void nextBytes(byte[] out) {
      if (pos + out.length > data.length) {
        throw new IllegalStateException("semilla agotada");
      }
      System.arraycopy(data, pos, out, 0, out.length);
      pos += out.length;
    }
  }
}
