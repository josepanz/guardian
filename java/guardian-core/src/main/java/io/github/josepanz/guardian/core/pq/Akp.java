package io.github.josepanz.guardian.core.pq;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.codec.B64u;
import io.github.josepanz.guardian.core.crypto.Bytes;
import io.github.josepanz.guardian.core.json.Json;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Claves JWK {@code AKP} de ML-DSA-65 (spec/PQ-PROFILES §7). La clave privada del JWK es la semilla
 * de 32 bytes; la clave expandida se deriva de forma determinista.
 */
public final class Akp {

  private Akp() {}

  /** Clave AKP importada. */
  public static final class Imported {
    private final byte[] publicKey;
    private final byte[] seed;
    private final String thumbprint;

    Imported(byte[] publicKey, byte[] seed, String thumbprint) {
      this.publicKey = publicKey;
      this.seed = seed;
      this.thumbprint = thumbprint;
    }

    /**
     * Clave pública de 1952 bytes.
     *
     * @return copia
     */
    public byte[] publicKey() {
      return publicKey.clone();
    }

    /**
     * Semilla privada si el JWK la traía; {@code null} si es solo público. El llamador debe
     * borrarla.
     *
     * @return copia o {@code null}
     */
    public byte[] seed() {
      return seed == null ? null : seed.clone();
    }

    /**
     * Thumbprint RFC 7638 del JWK.
     *
     * @return {@code b64u(SHA-256(...))}
     */
    public String thumbprint() {
      return thumbprint;
    }

    @Override
    public String toString() {
      return "Akp.Imported[thumbprint=" + thumbprint + ", seed=***]";
    }
  }

  /**
   * Thumbprint RFC 7638: SHA-256 de los miembros requeridos en orden lexicográfico.
   *
   * @param alg valor de {@code alg}
   * @param pub valor de {@code pub} ({@code b64u})
   * @return thumbprint {@code b64u}
   */
  public static String thumbprint(String alg, String pub) {
    String canon =
        "{\"alg\":" + Json.quote(alg) + ",\"kty\":\"AKP\",\"pub\":" + Json.quote(pub) + "}";
    try {
      return B64u.encode(
          MessageDigest.getInstance("SHA-256").digest(canon.getBytes(StandardCharsets.UTF_8)));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  /**
   * JWK público de la clave derivada de la semilla.
   *
   * @param seed semilla de 32 bytes
   * @param kid identificador de la clave
   * @return mapa ordenado {@code kty, alg, kid, use, pub}
   */
  public static Map<String, Object> publicJwk(byte[] seed, String kid) {
    byte[] pk = MlDsa65.keyPairFromSeed(seed).publicKey();
    Map<String, Object> jwk = new LinkedHashMap<String, Object>();
    jwk.put("kty", "AKP");
    jwk.put("alg", "ML-DSA-65");
    jwk.put("kid", kid);
    jwk.put("use", "sig");
    jwk.put("pub", B64u.encode(pk));
    return jwk;
  }

  /**
   * JWK privado (público más {@code priv} = semilla).
   *
   * @param seed semilla de 32 bytes
   * @param kid identificador de la clave
   * @return mapa ordenado
   */
  public static Map<String, Object> privateJwk(byte[] seed, String kid) {
    Map<String, Object> jwk = publicJwk(seed, kid);
    jwk.put("priv", B64u.encode(seed));
    return jwk;
  }

  private static byte[] b64Key(Object value) {
    if (!(value instanceof String)) {
      throw new GuardianException("BAD_KEY");
    }
    try {
      return B64u.decode((String) value);
    } catch (GuardianException e) {
      throw new GuardianException("BAD_KEY");
    }
  }

  /**
   * Valida un JWK AKP (ML-DSA-65) y devuelve sus claves crudas.
   *
   * @param jwk JWK como mapa
   * @return clave importada
   * @throws GuardianException {@code UNSUPPORTED_KEY}, {@code UNSUPPORTED_ALG}, {@code BAD_KEY},
   *     {@code BAD_KEY_LENGTH} o {@code KEY_MISMATCH}
   */
  public static Imported importJwk(Map<String, Object> jwk) {
    if (jwk == null || !"AKP".equals(jwk.get("kty"))) {
      throw new GuardianException("UNSUPPORTED_KEY");
    }
    if (!"ML-DSA-65".equals(jwk.get("alg"))) {
      throw new GuardianException("UNSUPPORTED_ALG");
    }
    Object pubText = jwk.get("pub");
    byte[] publicKey = b64Key(pubText);
    if (publicKey.length != MlDsa65.PUBLIC_KEY_LENGTH) {
      throw new GuardianException("BAD_KEY_LENGTH");
    }
    String thumbprint = thumbprint("ML-DSA-65", (String) pubText);
    if (!jwk.containsKey("priv")) {
      return new Imported(publicKey, null, thumbprint);
    }
    byte[] seed = b64Key(jwk.get("priv"));
    if (seed.length != MlDsa65.SEED_LENGTH) {
      throw new GuardianException("BAD_KEY_LENGTH");
    }
    byte[] derived = MlDsa65.keyPairFromSeed(seed).publicKey();
    if (!Bytes.constantTimeEquals(derived, publicKey)) {
      Bytes.wipe(seed);
      throw new GuardianException("KEY_MISMATCH");
    }
    return new Imported(publicKey, seed, thumbprint);
  }
}
