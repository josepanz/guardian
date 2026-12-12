package io.github.josepanz.guardian.core.confirm;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.codec.B64u;
import io.github.josepanz.guardian.core.crypto.EcdsaP256;
import io.github.josepanz.guardian.core.crypto.Ed25519;
import io.github.josepanz.guardian.core.json.Json;
import java.math.BigInteger;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Verificador de pruebas DPoP (RFC 9449), función pura: valida {@code typ}, {@code alg} (ES256 o
 * EdDSA), la {@code jwk} pública del propio header, la firma, {@code htm}, {@code htu}, la
 * antigüedad de {@code iat} y {@code ath}, y calcula el thumbprint (RFC 7638) para compararlo con
 * {@code cnf.jkt}. El anti-replay del {@code jti} es del llamador, que tiene el store compartido.
 * Solo usa las primitivas del core (sin dependencias nuevas).
 */
public final class Dpop {

  /** Tipo de JWT de una prueba DPoP. */
  public static final String TYP = "dpop+jwt";

  private static final List<String> PRIVATE_MEMBERS =
      Arrays.asList("d", "p", "q", "dp", "dq", "qi", "k");
  private static final BigInteger P =
      new BigInteger("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", 16);
  private static final BigInteger B =
      new BigInteger("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16);

  private Dpop() {}

  /** Resultado de una prueba válida. */
  public static final class Verified {
    private final String jkt;
    private final String jti;
    private final long iat;

    Verified(String jkt, String jti, long iat) {
      this.jkt = jkt;
      this.jti = jti;
      this.iat = iat;
    }

    /**
     * Thumbprint de la clave de la prueba.
     *
     * @return b64u de SHA-256 del JWK canónico (RFC 7638)
     */
    public String jkt() {
      return jkt;
    }

    /**
     * Identificador de la prueba.
     *
     * @return {@code jti}
     */
    public String jti() {
      return jti;
    }

    /**
     * Emisión.
     *
     * @return {@code iat} en segundos Unix
     */
    public long iat() {
      return iat;
    }
  }

  /**
   * Verifica una prueba DPoP.
   *
   * @param proof JWT de la cabecera {@code DPoP}
   * @param method método HTTP de la request
   * @param url URL absoluta pública del endpoint (sin query ni fragmento)
   * @param now segundos Unix actuales
   * @param maxAgeSeconds antigüedad máxima y tolerancia a futuro de {@code iat}
   * @param accessToken access token presentado (exige {@code ath} correcto) o {@code null}
   * @return thumbprint, jti e iat
   * @throws GuardianException {@code DPOP_BAD_FORMAT}, {@code DPOP_BAD_TYP}, {@code DPOP_BAD_ALG},
   *     {@code DPOP_BAD_JWK}, {@code DPOP_INVALID_SIGNATURE}, {@code DPOP_BAD_HTM}, {@code
   *     DPOP_BAD_HTU}, {@code DPOP_BAD_CLAIMS}, {@code DPOP_STALE} o {@code DPOP_BAD_ATH}
   */
  public static Verified verify(
      String proof, String method, String url, long now, long maxAgeSeconds, String accessToken) {
    String[] parts = proof.split("\\.", -1);
    if (parts.length != 3) {
      throw new GuardianException("DPOP_BAD_FORMAT");
    }
    Map<String, Object> header;
    Map<String, Object> payload;
    byte[] sig;
    try {
      header = Json.parseObject(new String(B64u.decode(parts[0]), StandardCharsets.UTF_8));
      payload = Json.parseObject(new String(B64u.decode(parts[1]), StandardCharsets.UTF_8));
      sig = B64u.decode(parts[2]);
    } catch (GuardianException e) {
      throw new GuardianException("DPOP_BAD_FORMAT");
    }
    if (!TYP.equals(header.get("typ"))) {
      throw new GuardianException("DPOP_BAD_TYP");
    }
    Object alg = header.get("alg");
    if (!"ES256".equals(alg) && !"EdDSA".equals(alg)) {
      throw new GuardianException("DPOP_BAD_ALG");
    }
    Object jwkObj = header.get("jwk");
    if (!(jwkObj instanceof Map)) {
      throw new GuardianException("DPOP_BAD_JWK");
    }
    @SuppressWarnings("unchecked")
    Map<String, Object> jwk = (Map<String, Object>) jwkObj;
    for (String m : PRIVATE_MEMBERS) {
      if (jwk.containsKey(m)) {
        throw new GuardianException("DPOP_BAD_JWK");
      }
    }
    byte[] input = (parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII);
    String jkt;
    boolean ok;
    if ("ES256".equals(alg)) {
      byte[] x = coordinate(jwk, "x", "EC", "P-256");
      byte[] y = coordinate(jwk, "y", null, null);
      if (!onCurve(x, y)) {
        throw new GuardianException("DPOP_BAD_JWK");
      }
      jkt =
          thumbprint(
              "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\""
                  + B64u.encode(x)
                  + "\",\"y\":\""
                  + B64u.encode(y)
                  + "\"}");
      ok = EcdsaP256.verify(EcdsaP256.publicKey(x, y), input, sig);
    } else {
      byte[] x = coordinate(jwk, "x", "OKP", "Ed25519");
      jkt = thumbprint("{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"" + B64u.encode(x) + "\"}");
      ok = Ed25519.verify(x, input, sig);
    }
    if (!ok) {
      throw new GuardianException("DPOP_INVALID_SIGNATURE");
    }
    if (!method.toUpperCase(Locale.ROOT).equals(payload.get("htm"))) {
      throw new GuardianException("DPOP_BAD_HTM");
    }
    Object htu = payload.get("htu");
    if (!(htu instanceof String) || !normalizeHtu((String) htu).equals(normalizeHtu(url))) {
      throw new GuardianException("DPOP_BAD_HTU");
    }
    Object iat = payload.get("iat");
    Object jti = payload.get("jti");
    if (!(iat instanceof Long) || !(jti instanceof String) || ((String) jti).isEmpty()) {
      throw new GuardianException("DPOP_BAD_CLAIMS");
    }
    long at = (Long) iat;
    if (at > now + maxAgeSeconds || now - at > maxAgeSeconds) {
      throw new GuardianException("DPOP_STALE");
    }
    if (accessToken != null && !sha256B64u(accessToken).equals(payload.get("ath"))) {
      throw new GuardianException("DPOP_BAD_ATH");
    }
    return new Verified(jkt, (String) jti, at);
  }

  /**
   * SHA-256 en b64u de un texto ASCII (para {@code ath} y claves de {@code jti}).
   *
   * @param text entrada
   * @return digest b64u sin relleno
   */
  public static String sha256B64u(String text) {
    try {
      return B64u.encode(
          MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8)));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  private static String thumbprint(String canonicalJwk) {
    return sha256B64u(canonicalJwk);
  }

  /** Coordenada b64u de 32 bytes; si {@code kty} no es {@code null}, exige kty y crv. */
  private static byte[] coordinate(Map<String, Object> jwk, String name, String kty, String crv) {
    if (kty != null && (!kty.equals(jwk.get("kty")) || !crv.equals(jwk.get("crv")))) {
      throw new GuardianException("DPOP_BAD_JWK");
    }
    Object v = jwk.get(name);
    if (!(v instanceof String)) {
      throw new GuardianException("DPOP_BAD_JWK");
    }
    try {
      return B64u.decodeExact((String) v, 32, "DPOP_BAD_JWK");
    } catch (GuardianException e) {
      throw new GuardianException("DPOP_BAD_JWK");
    }
  }

  private static boolean onCurve(byte[] xb, byte[] yb) {
    BigInteger x = new BigInteger(1, xb);
    BigInteger y = new BigInteger(1, yb);
    if (x.compareTo(P) >= 0 || y.compareTo(P) >= 0) {
      return false;
    }
    BigInteger left = y.multiply(y).mod(P);
    BigInteger right =
        x.multiply(x).multiply(x).subtract(BigInteger.valueOf(3).multiply(x)).add(B).mod(P);
    return left.equals(right);
  }

  /**
   * Normaliza una URL a {@code esquema://host[:puerto]/ruta} (sin query ni fragmento, esquema y
   * host en minúscula, sin el puerto por defecto).
   *
   * @param raw URL absoluta
   * @return forma comparable
   * @throws GuardianException {@code DPOP_BAD_HTU} si no es una URL http(s) absoluta
   */
  public static String normalizeHtu(String raw) {
    try {
      URI u = new URI(raw);
      String scheme = u.getScheme() == null ? "" : u.getScheme().toLowerCase(Locale.ROOT);
      if ((!"https".equals(scheme) && !"http".equals(scheme)) || u.getHost() == null) {
        throw new GuardianException("DPOP_BAD_HTU");
      }
      int port = u.getPort();
      boolean dflt =
          port < 0
              || (port == 443 && "https".equals(scheme))
              || (port == 80 && "http".equals(scheme));
      String path = u.getRawPath() == null || u.getRawPath().isEmpty() ? "/" : u.getRawPath();
      return scheme
          + "://"
          + u.getHost().toLowerCase(Locale.ROOT)
          + (dflt ? "" : ":" + port)
          + path;
    } catch (java.net.URISyntaxException e) {
      throw new GuardianException("DPOP_BAD_HTU");
    }
  }
}
