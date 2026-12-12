package io.github.josepanz.guardian.core.grs;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.crypto.Bytes;
import io.github.josepanz.guardian.core.crypto.EcdsaP256;
import io.github.josepanz.guardian.core.crypto.Ed25519;
import io.github.josepanz.guardian.core.crypto.Hmac;
import io.github.josepanz.guardian.core.pq.MlDsa65;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.PublicKey;

/**
 * Clave registrada para un kid (patrón strategy por esquema). Una clave de solo verificación no
 * firma. El algoritmo sale siempre de la clave registrada, nunca del request. {@code toString}
 * enmascara.
 */
public abstract class Grs1Key {

  private final Grs1Scheme scheme;

  private Grs1Key(Grs1Scheme scheme) {
    this.scheme = scheme;
  }

  /**
   * Esquema de la clave.
   *
   * @return esquema
   */
  public final Grs1Scheme scheme() {
    return scheme;
  }

  /**
   * Firma el canonical.
   *
   * @param canonical bytes UTF-8 del canonical
   * @return firma ({@code r || s} para ES256)
   * @throws GuardianException {@code CANNOT_SIGN} si la clave es de solo verificación
   */
  public abstract byte[] sign(byte[] canonical);

  /**
   * Verifica la firma en tiempo constante o con las primitivas de la plataforma.
   *
   * @param canonical bytes UTF-8 del canonical
   * @param signature firma presentada
   * @return {@code true} si es válida; nunca lanza ante firmas malformadas
   */
  public abstract boolean verify(byte[] canonical, byte[] signature);

  @Override
  public final String toString() {
    return "Grs1Key[" + scheme.wire() + ", material=***]";
  }

  /**
   * Clave HMAC (se copia).
   *
   * @param key clave de 32 bytes o más
   * @return clave registrable
   */
  public static Grs1Key hmac(byte[] key) {
    final byte[] k = key.clone();
    return new Grs1Key(Grs1Scheme.HMAC_SHA256) {
      @Override
      public byte[] sign(byte[] canonical) {
        return Hmac.sha256(k, canonical);
      }

      @Override
      public boolean verify(byte[] canonical, byte[] signature) {
        return Bytes.constantTimeEquals(Hmac.sha256(k, canonical), signature);
      }
    };
  }

  /**
   * Clave pública ES256 (solo verifica).
   *
   * @param x coordenada x de 32 bytes
   * @param y coordenada y de 32 bytes
   * @return clave registrable
   */
  public static Grs1Key es256Public(byte[] x, byte[] y) {
    final PublicKey pub = EcdsaP256.publicKey(x, y);
    return new Grs1Key(Grs1Scheme.ES256) {
      @Override
      public byte[] sign(byte[] canonical) {
        throw new GuardianException("CANNOT_SIGN");
      }

      @Override
      public boolean verify(byte[] canonical, byte[] signature) {
        return EcdsaP256.verify(pub, canonical, signature);
      }
    };
  }

  /**
   * Par ES256 (firma y verifica).
   *
   * @param d escalar privado de 32 bytes
   * @param x coordenada x pública
   * @param y coordenada y pública
   * @return clave registrable
   */
  public static Grs1Key es256Pair(byte[] d, byte[] x, byte[] y) {
    final PrivateKey priv = EcdsaP256.privateKey(d);
    final PublicKey pub = EcdsaP256.publicKey(x, y);
    return new Grs1Key(Grs1Scheme.ES256) {
      @Override
      public byte[] sign(byte[] canonical) {
        return EcdsaP256.sign(priv, canonical);
      }

      @Override
      public boolean verify(byte[] canonical, byte[] signature) {
        return EcdsaP256.verify(pub, canonical, signature);
      }
    };
  }

  /**
   * Clave pública Ed25519 (solo verifica).
   *
   * @param publicKey clave pública de 32 bytes
   * @return clave registrable
   */
  public static Grs1Key ed25519Public(byte[] publicKey) {
    final byte[] pub = publicKey.clone();
    return new Grs1Key(Grs1Scheme.ED25519) {
      @Override
      public byte[] sign(byte[] canonical) {
        throw new GuardianException("CANNOT_SIGN");
      }

      @Override
      public boolean verify(byte[] canonical, byte[] signature) {
        return Ed25519.verify(pub, canonical, signature);
      }
    };
  }

  /**
   * Clave Ed25519 con semilla (firma y verifica).
   *
   * @param seed semilla privada de 32 bytes
   * @return clave registrable
   */
  public static Grs1Key ed25519Seed(byte[] seed) {
    final byte[] s = seed.clone();
    final byte[] pub = Ed25519.publicKey(s);
    return new Grs1Key(Grs1Scheme.ED25519) {
      @Override
      public byte[] sign(byte[] canonical) {
        return Ed25519.sign(s, canonical);
      }

      @Override
      public boolean verify(byte[] canonical, byte[] signature) {
        return Ed25519.verify(pub, canonical, signature);
      }
    };
  }

  private static final byte[] MLDSA_CONTEXT = "GRS1-MLDSA65".getBytes(StandardCharsets.US_ASCII);

  /**
   * Clave de verificación ML-DSA-65 ({@code GRS1-MLDSA65}).
   *
   * @param publicKey clave pública de 1952 bytes
   * @return clave que solo verifica
   */
  public static Grs1Key mldsa65Public(byte[] publicKey) {
    final byte[] pub = publicKey.clone();
    return new Grs1Key(Grs1Scheme.MLDSA65) {
      @Override
      public byte[] sign(byte[] canonical) {
        throw new GuardianException("CANNOT_SIGN");
      }

      @Override
      public boolean verify(byte[] canonical, byte[] signature) {
        return MlDsa65.verify(pub, canonical, signature, MLDSA_CONTEXT);
      }
    };
  }

  /**
   * Clave de firma ML-DSA-65 a partir de la semilla; las firmas son aleatorias (hedged).
   *
   * @param seed semilla de 32 bytes
   * @return clave que firma y verifica
   */
  public static Grs1Key mldsa65Seed(byte[] seed) {
    return mldsa65(seed, false);
  }

  /** Variante de firma determinista: solo para vectores. */
  static Grs1Key mldsa65SeedDeterministic(byte[] seed) {
    return mldsa65(seed, true);
  }

  private static Grs1Key mldsa65(byte[] seed, final boolean deterministic) {
    final byte[] s = seed.clone();
    final byte[] pub = MlDsa65.keyPairFromSeed(s).publicKey();
    return new Grs1Key(Grs1Scheme.MLDSA65) {
      @Override
      public byte[] sign(byte[] canonical) {
        return deterministic
            ? MlDsa65.signDeterministic(s, canonical, MLDSA_CONTEXT)
            : MlDsa65.sign(s, canonical, MLDSA_CONTEXT);
      }

      @Override
      public boolean verify(byte[] canonical, byte[] signature) {
        return MlDsa65.verify(pub, canonical, signature, MLDSA_CONTEXT);
      }
    };
  }
}
