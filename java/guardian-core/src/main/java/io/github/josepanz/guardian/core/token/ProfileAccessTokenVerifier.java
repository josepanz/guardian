package io.github.josepanz.guardian.core.token;

import com.nimbusds.jose.jwk.JWKSet;
import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.codec.B64u;
import io.github.josepanz.guardian.core.json.Json;
import io.github.josepanz.guardian.core.pq.HybridJws;
import io.github.josepanz.guardian.core.pq.PqProfile;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Verificación de access tokens bajo un perfil criptográfico (spec/PQ-PROFILES §6 y TOKENS §1.1).
 * Patrón: adapter que compone {@link HybridJws#verify} (las firmas que exige el perfil) con la
 * validación de claims de {@link AccessTokenVerifier}. El perfil lo fija la política del
 * verificador, no el emisor del token: {@code hybrid} exige ES256 y ML-DSA-65; {@code pq},
 * ML-DSA-65; un token al que le falta una firma exigida se rechaza (fallo cerrado). El {@code alg}
 * de cada firma sale de la JWKS (EC P-256 o {@code AKP}), nunca del header.
 */
public final class ProfileAccessTokenVerifier {

  private static final int MLDSA65_PUBLIC_KEY_LEN = 1952;

  private final PqProfile profile;
  private final Map<String, HybridJws.VerifyKey> keys;
  private final AccessTokenVerifier claimsCheck;

  /**
   * Crea el verificador.
   *
   * @param profile perfil del verificador
   * @param jwks claves públicas como JSON (EC P-256 con {@code alg} ES256 y {@code AKP} con {@code
   *     alg} ML-DSA-65); el resto se ignora
   * @param issuer emisor esperado
   * @param audience audiencia esperada
   * @param leewaySeconds tolerancia de reloj
   */
  public ProfileAccessTokenVerifier(
      PqProfile profile,
      List<Map<String, Object>> jwks,
      String issuer,
      String audience,
      long leewaySeconds) {
    this.profile = profile;
    this.keys = resolve(jwks);
    this.claimsCheck = new AccessTokenVerifier(new JWKSet(), issuer, audience, leewaySeconds);
  }

  private static Map<String, HybridJws.VerifyKey> resolve(List<Map<String, Object>> jwks) {
    Map<String, HybridJws.VerifyKey> out = new HashMap<String, HybridJws.VerifyKey>();
    for (Map<String, Object> k : jwks) {
      Object kid = k.get("kid");
      if (!(kid instanceof String) || out.containsKey(kid)) {
        continue;
      }
      try {
        if ("EC".equals(k.get("kty"))
            && "P-256".equals(k.get("crv"))
            && "ES256".equals(k.get("alg"))
            && k.get("x") instanceof String
            && k.get("y") instanceof String) {
          out.put(
              (String) kid,
              HybridJws.VerifyKey.es256(
                  B64u.decode((String) k.get("x")), B64u.decode((String) k.get("y"))));
        } else if ("AKP".equals(k.get("kty"))
            && "ML-DSA-65".equals(k.get("alg"))
            && k.get("pub") instanceof String) {
          byte[] pub = B64u.decode((String) k.get("pub"));
          if (pub.length == MLDSA65_PUBLIC_KEY_LEN) {
            out.put((String) kid, HybridJws.VerifyKey.mlDsa65(pub));
          }
        }
      } catch (GuardianException e) {
        // clave ilegible: el kid queda desconocido (fallo cerrado)
      }
    }
    return out;
  }

  /**
   * Verifica un token.
   *
   * @param token JWS compacto (con {@code pqs} para {@code hybrid}, {@code ML-DSA-65} para {@code
   *     pq})
   * @param now segundos Unix actuales
   * @return claims verificados
   * @throws GuardianException con el código del primer paso que falla
   */
  public AccessTokenClaims verify(String token, long now) {
    HybridJws.Verified jws =
        HybridJws.verify(
            token,
            profile,
            new HybridJws.KeyResolver() {
              @Override
              public HybridJws.VerifyKey resolve(String kid) {
                return keys.get(kid);
              }
            });
    if (!"at+jwt".equals(typ(token))) {
      throw new GuardianException("BAD_TYP");
    }
    Map<String, Object> claims;
    try {
      claims = Json.parseObject(new String(jws.payload(), StandardCharsets.UTF_8));
    } catch (GuardianException e) {
      throw new GuardianException("BAD_FORMAT");
    }
    return claimsCheck.validateClaims(claims, now);
  }

  private static String typ(String token) {
    try {
      String header = token.substring(0, token.indexOf('.'));
      Object typ =
          Json.parseObject(new String(B64u.decode(header), StandardCharsets.UTF_8)).get("typ");
      return typ instanceof String ? (String) typ : null;
    } catch (RuntimeException e) {
      return null;
    }
  }
}
