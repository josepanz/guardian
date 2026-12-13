package io.github.josepanz.guardian.core.token;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.OctetKeyPair;
import com.nimbusds.jose.util.Base64URL;
import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.codec.B64u;
import io.github.josepanz.guardian.core.crypto.Ed25519;
import io.github.josepanz.guardian.core.json.Json;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Verificación de access tokens (RFC 9068) en el orden normativo de TOKENS §1.1. El {@code alg}
 * sale de la clave registrada, no del header (rechaza {@code none} y la confusión HS256/RS256);
 * {@code typ}, {@code iss} y {@code aud} son obligatorios. ES256 se verifica con nimbus-jose-jwt;
 * EdDSA con {@link Ed25519} (la verificación EdDSA de nimbus exige Tink, fuera de las dependencias
 * permitidas). El parseo JSON es el estricto del core, que rechaza claves duplicadas.
 */
public final class AccessTokenVerifier {

  private static final Set<String> REQUIRED =
      new HashSet<String>(
          Arrays.asList("iss", "aud", "sub", "jti", "exp", "iat", "nbf", "tid", "client_id"));

  private final Map<String, JWK> keys = new HashMap<String, JWK>();
  private final String issuer;
  private final String audience;
  private final long leeway;

  /**
   * Crea el verificador.
   *
   * @param jwks claves públicas; solo se usan las que declaran {@code alg} {@code ES256} (EC P-256)
   *     o {@code EdDSA} (OKP Ed25519)
   * @param issuer emisor esperado (obligatorio, no vacío)
   * @param audience audiencia esperada (obligatoria, no vacía)
   * @param leewaySeconds tolerancia de reloj, de 0 a 60 recomendado
   */
  public AccessTokenVerifier(JWKSet jwks, String issuer, String audience, long leewaySeconds) {
    if (issuer == null || issuer.isEmpty() || audience == null || audience.isEmpty()) {
      throw new GuardianException("INVALID_PARAMS", "issuer y audience son obligatorios");
    }
    if (leewaySeconds < 0) {
      throw new GuardianException("INVALID_PARAMS", "leeway negativo");
    }
    for (JWK k : jwks.getKeys()) {
      if (k.getKeyID() == null || k.getAlgorithm() == null) {
        continue; // sin kid o sin alg declarado no se puede usar (fallo cerrado)
      }
      boolean es =
          k instanceof ECKey
              && Curve.P_256.equals(((ECKey) k).getCurve())
              && "ES256".equals(k.getAlgorithm().getName());
      boolean ed =
          k instanceof OctetKeyPair
              && Curve.Ed25519.equals(((OctetKeyPair) k).getCurve())
              && "EdDSA".equals(k.getAlgorithm().getName());
      if (es || ed) {
        keys.put(k.getKeyID(), k.toPublicJWK());
      }
    }
    this.issuer = issuer;
    this.audience = audience;
    this.leeway = leewaySeconds;
  }

  /**
   * Verifica un token.
   *
   * @param token JWS compacto
   * @param now segundos Unix actuales
   * @return claims verificados
   * @throws GuardianException con el código del primer paso que falla
   */
  public AccessTokenClaims verify(String token, long now) {
    String[] parts = token.split("\\.", -1);
    if (parts.length != 3) {
      throw new GuardianException("BAD_FORMAT");
    }
    Map<String, Object> header;
    Map<String, Object> claims;
    byte[] signature;
    try {
      header = Json.parseObject(new String(B64u.decode(parts[0]), StandardCharsets.UTF_8));
      claims = Json.parseObject(new String(B64u.decode(parts[1]), StandardCharsets.UTF_8));
      signature = B64u.decode(parts[2]);
    } catch (GuardianException e) {
      throw new GuardianException("BAD_FORMAT");
    }
    if (header.containsKey("crit")) {
      throw new GuardianException("UNSUPPORTED_CRIT");
    }
    Object kid = header.get("kid");
    JWK key = kid instanceof String ? keys.get(kid) : null;
    if (key == null) {
      throw new GuardianException("UNKNOWN_KID");
    }
    String keyAlg = key.getAlgorithm().getName();
    if (!keyAlg.equals(header.get("alg"))) {
      throw new GuardianException("ALG_MISMATCH");
    }
    if (!"at+jwt".equals(header.get("typ"))) {
      throw new GuardianException("BAD_TYP");
    }
    byte[] signingInput = (parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII);
    if (!verifySignature(key, signingInput, signature)) {
      throw new GuardianException("INVALID_SIGNATURE");
    }
    checkClaims(claims, now);
    return new AccessTokenClaims(claims);
  }

  /**
   * Valida los claims de un access token ya autenticado por otro camino (perfiles {@code hybrid} y
   * {@code pq}, que verifican la firma con {@link ProfileAccessTokenVerifier}): requeridos, {@code
   * iss}, {@code aud}, ventana de tiempo y tipos, con el mismo orden y los mismos códigos.
   *
   * @param claims payload ya parseado
   * @param now segundos Unix actuales
   * @return claims verificados
   */
  AccessTokenClaims validateClaims(Map<String, Object> claims, long now) {
    checkClaims(claims, now);
    return new AccessTokenClaims(claims);
  }

  private static boolean verifySignature(JWK key, byte[] signingInput, byte[] signature) {
    try {
      if (key instanceof ECKey) {
        ECDSAVerifier verifier = new ECDSAVerifier(((ECKey) key).toECPublicKey());
        return verifier.verify(
            new JWSHeader.Builder(JWSAlgorithm.ES256).build(),
            signingInput,
            Base64URL.encode(signature));
      }
      return Ed25519.verify(((OctetKeyPair) key).getDecodedX(), signingInput, signature);
    } catch (JOSEException | RuntimeException e) {
      return false;
    }
  }

  private void checkClaims(Map<String, Object> claims, long now) {
    for (String name : REQUIRED) {
      if (!claims.containsKey(name)) {
        throw new GuardianException("MISSING_CLAIM");
      }
    }
    if (!issuer.equals(claims.get("iss"))) {
      throw new GuardianException("BAD_ISSUER");
    }
    if (!audienceMatches(claims.get("aud"))) {
      throw new GuardianException("BAD_AUDIENCE");
    }
    long exp = integer(claims.get("exp"));
    long iat = integer(claims.get("iat"));
    long nbf = integer(claims.get("nbf"));
    if (now >= exp + leeway) {
      throw new GuardianException("EXPIRED");
    }
    if (now < nbf - leeway) {
      throw new GuardianException("NOT_YET_VALID");
    }
    if (iat > now + leeway) {
      throw new GuardianException("IAT_IN_FUTURE");
    }
  }

  private boolean audienceMatches(Object aud) {
    if (aud instanceof String) {
      return audience.equals(aud);
    }
    if (aud instanceof List) {
      for (Object a : (List<?>) aud) {
        if (audience.equals(a)) {
          return true;
        }
      }
    }
    return false;
  }

  private static long integer(Object o) {
    if (!(o instanceof Long)) {
      throw new GuardianException("BAD_CLAIM_TYPE");
    }
    return (Long) o;
  }
}
