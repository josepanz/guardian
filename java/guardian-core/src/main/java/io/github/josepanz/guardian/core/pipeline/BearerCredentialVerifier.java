package io.github.josepanz.guardian.core.pipeline;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.codec.B64u;
import io.github.josepanz.guardian.core.introspection.IntrospectionClient;
import io.github.josepanz.guardian.core.json.Json;
import io.github.josepanz.guardian.core.jwks.RemoteJwkSource;
import io.github.josepanz.guardian.core.token.AccessTokenVerifier;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Verificador de Bearer (strategy con dos modos). Un JWT ({@code embedded}) se verifica contra la
 * JWKS remota con {@link AccessTokenVerifier} (que fija {@code alg}, {@code typ}, {@code iss} y
 * {@code aud}); un token opaco ({@code reference}) se introspecciona (RFC 7662). Cada modo es
 * opcional pero al menos uno debe estar configurado. Los tokens ligados por {@code cnf} (DPoP,
 * mTLS) se rechazan: este adapter no verifica la prueba de posesión (fallo cerrado).
 */
public final class BearerCredentialVerifier implements CredentialVerifier {

  private static final Pattern BEARER = Pattern.compile("[A-Za-z0-9._~+/=-]{20,4096}");

  private final RemoteJwkSource jwks;
  private final String issuer;
  private final String audience;
  private final long leewaySeconds;
  private final IntrospectionClient introspection;
  private final String expectedIssuer;
  private final String expectedAudience;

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
      throw new GuardianException("UNSUPPORTED_BINDING");
    }
    return new VerifiedCredential(CredentialType.BEARER, claims);
  }

  private Map<String, Object> verifyJwt(String token, long now) {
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
}
