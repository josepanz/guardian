package io.github.josepanz.guardian.core.pipeline;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.codec.B64u;
import io.github.josepanz.guardian.core.confirm.Confirmation;
import io.github.josepanz.guardian.core.introspection.IntrospectionClient;
import io.github.josepanz.guardian.core.json.Json;
import io.github.josepanz.guardian.core.jwks.RemoteJwkSource;
import io.github.josepanz.guardian.core.pq.PqProfile;
import io.github.josepanz.guardian.core.token.AccessTokenVerifier;
import io.github.josepanz.guardian.core.token.ProfileAccessTokenVerifier;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Verificador de Bearer (strategy con dos modos). Un JWT ({@code embedded}) se verifica contra la
 * JWKS remota con {@link AccessTokenVerifier} (que fija {@code alg}, {@code typ}, {@code iss} y
 * {@code aud}); un token opaco ({@code reference}) se introspecciona (RFC 7662). Cada modo es
 * opcional pero al menos uno debe estar configurado. Los tokens ligados por {@code cnf} (DPoP RFC
 * 9449, mTLS RFC 8705) se verifican con {@link Confirmation}; sin configuración de la prueba que
 * corresponde, se rechazan (fallo cerrado).
 *
 * <p>El perfil criptográfico del verificador ({@link PqProfile}, {@code classic} por defecto)
 * decide las firmas que se exigen: con {@code hybrid} (ES256 y ML-DSA-65 en {@code pqs}) o {@code
 * pq} (ML-DSA-65) el JWT se verifica con {@link ProfileAccessTokenVerifier} (spec/PQ-PROFILES §6);
 * un token con menos firmas de las exigidas se rechaza.
 */
public final class BearerCredentialVerifier implements CredentialVerifier {

  private static final Pattern BEARER = Pattern.compile("[A-Za-z0-9._~+/=-]{20,16384}");

  private final RemoteJwkSource jwks;
  private final String issuer;
  private final String audience;
  private final long leewaySeconds;
  private final IntrospectionClient introspection;
  private final String expectedIssuer;
  private final String expectedAudience;
  private final Confirmation.Options confirmation;
  private final PqProfile profile;

  /**
   * Crea el verificador.
   *
   * @param jwks fuente JWKS o {@code null} para no aceptar JWT
   * @param issuer emisor esperado (obligatorio si hay JWKS)
   * @param audience audiencia esperada (obligatoria si hay JWKS)
   * @param leewaySeconds tolerancia de reloj
   * @param introspection cliente de introspección o {@code null} para no aceptar tokens opacos
   */
  public BearerCredentialVerifier(
      RemoteJwkSource jwks,
      String issuer,
      String audience,
      long leewaySeconds,
      IntrospectionClient introspection) {
    this(jwks, issuer, audience, leewaySeconds, introspection, null);
  }

  /**
   * Crea el verificador con verificación de {@code cnf}.
   *
   * @param jwks fuente JWKS o {@code null} para no aceptar JWT
   * @param issuer emisor esperado (obligatorio si hay JWKS)
   * @param audience audiencia esperada (obligatoria si hay JWKS)
   * @param leewaySeconds tolerancia de reloj
   * @param introspection cliente de introspección o {@code null} para no aceptar tokens opacos
   * @param confirmation DPoP y/o mTLS para tokens con {@code cnf}, o {@code null} para rechazarlos
   */
  public BearerCredentialVerifier(
      RemoteJwkSource jwks,
      String issuer,
      String audience,
      long leewaySeconds,
      IntrospectionClient introspection,
      Confirmation.Options confirmation) {
    this(jwks, issuer, audience, leewaySeconds, introspection, confirmation, PqProfile.CLASSIC);
  }

  /**
   * Crea el verificador con perfil criptográfico.
   *
   * @param jwks fuente JWKS o {@code null} para no aceptar JWT
   * @param issuer emisor esperado (obligatorio si hay JWKS)
   * @param audience audiencia esperada (obligatoria si hay JWKS)
   * @param leewaySeconds tolerancia de reloj
   * @param introspection cliente de introspección o {@code null} para no aceptar tokens opacos
   * @param confirmation DPoP y/o mTLS para tokens con {@code cnf}, o {@code null} para rechazarlos
   * @param profile perfil del verificador: {@code CLASSIC}, {@code HYBRID} o {@code PQ}
   */
  public BearerCredentialVerifier(
      RemoteJwkSource jwks,
      String issuer,
      String audience,
      long leewaySeconds,
      IntrospectionClient introspection,
      Confirmation.Options confirmation,
      PqProfile profile) {
    if (profile == null) {
      throw new GuardianException("UNKNOWN_PROFILE");
    }
    this.profile = profile;
    if (jwks == null && introspection == null) {
      throw new GuardianException("INVALID_PARAMS", "se requiere JWKS o introspección");
    }
    if (jwks != null && (issuer == null || audience == null)) {
      throw new GuardianException("INVALID_PARAMS", "issuer y audience son obligatorios");
    }
    this.jwks = jwks;
    this.issuer = issuer;
    this.audience = audience;
    this.leewaySeconds = leewaySeconds;
    this.introspection = introspection;
    this.expectedIssuer = issuer;
    this.expectedAudience = audience;
    this.confirmation = confirmation;
  }

  @Override
  public String type() {
    return CredentialType.BEARER;
  }

  @Override
  public VerifiedCredential verify(Credential credential, long now) {
    byte[] raw = credential.value();
    String token = new String(raw, StandardCharsets.US_ASCII);
    java.util.Arrays.fill(raw, (byte) 0);
    if (!BEARER.matcher(token).matches()) {
      throw new GuardianException("BAD_FORMAT");
    }
    boolean jwtShaped = token.indexOf('.') > 0 && token.split("\\.", -1).length == 3;
    Map<String, Object> claims;
    if (jwtShaped && jwks != null) {
      claims = verifyJwt(token, now);
    } else if (!jwtShaped && introspection != null) {
      claims = introspect(token);
    } else {
      throw new GuardianException("UNSUPPORTED_CREDENTIAL", "modo de token no configurado");
    }
    if (claims.containsKey("cnf")) {
      if (confirmation == null || credential.request() == null) {
        throw new GuardianException("UNSUPPORTED_BINDING");
      }
      Confirmation.assertConfirmation(claims, token, credential.request(), now, confirmation);
    }
    return new VerifiedCredential(CredentialType.BEARER, claims);
  }

  private Map<String, Object> verifyJwt(String token, long now) {
    if (profile != PqProfile.CLASSIC) {
      String[] kids = unverifiedKids(token);
      ProfileAccessTokenVerifier verifier =
          new ProfileAccessTokenVerifier(
              profile, jwks.rawKeysFor(kids), issuer, audience, leewaySeconds);
      return new LinkedHashMap<String, Object>(verifier.verify(token, now).all());
    }
    String kid = unverifiedKid(token);
    AccessTokenVerifier verifier =
        new AccessTokenVerifier(jwks.keysFor(kid), issuer, audience, leewaySeconds);
    return new LinkedHashMap<String, Object>(verifier.verify(token, now).all());
  }

  private Map<String, Object> introspect(String token) {
    Map<String, Object> claims = new LinkedHashMap<String, Object>(introspection.introspect(token));
    if (expectedIssuer != null && !expectedIssuer.equals(claims.get("iss"))) {
      throw new GuardianException("BAD_ISSUER");
    }
    if (expectedAudience != null && !audienceMatches(claims.get("aud"))) {
      throw new GuardianException("BAD_AUDIENCE");
    }
    return claims;
  }

  private boolean audienceMatches(Object aud) {
    if (aud instanceof String) {
      return expectedAudience.equals(aud);
    }
    return aud instanceof List && ((List<?>) aud).contains(expectedAudience);
  }

  private static String unverifiedKid(String token) {
    try {
      String header = token.substring(0, token.indexOf('.'));
      Object kid =
          Json.parseObject(new String(B64u.decode(header), StandardCharsets.UTF_8)).get("kid");
      return kid instanceof String ? (String) kid : null;
    } catch (GuardianException e) {
      throw new GuardianException("BAD_FORMAT");
    }
  }

  /** {@code kid} y {@code pqk} del header sin verificar: solo deciden si refrescar la JWKS. */
  private static String[] unverifiedKids(String token) {
    try {
      String header = token.substring(0, token.indexOf('.'));
      Map<String, Object> h =
          Json.parseObject(new String(B64u.decode(header), StandardCharsets.UTF_8));
      Object kid = h.get("kid");
      Object pqk = h.get("pqk");
      return new String[] {
        kid instanceof String ? (String) kid : null, pqk instanceof String ? (String) pqk : null
      };
    } catch (GuardianException e) {
      throw new GuardianException("BAD_FORMAT");
    }
  }
}
