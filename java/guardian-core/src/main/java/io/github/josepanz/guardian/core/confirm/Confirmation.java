package io.github.josepanz.guardian.core.confirm;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.crypto.Bytes;
import io.github.josepanz.guardian.core.grs.NonceStore;
import io.github.josepanz.guardian.core.pipeline.CredentialRequest;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.function.Function;

/**
 * Prueba de posesión de tokens con {@code cnf} (CREDENTIAL-VERIFY §9). Strategy por miembro de
 * {@code cnf}: {@code jkt} se verifica con DPoP (RFC 9449, {@link Dpop}) y {@code x5t#S256} con el
 * thumbprint del certificado cliente que informa la aplicación o su proxy de confianza (RFC 8705).
 * Fallo cerrado: sin configuración para el miembro presente, un miembro desconocido o una prueba
 * ausente o inválida rechazan; sin store para el {@code jti}, {@code STORE_UNAVAILABLE} (503). El
 * adapter nunca confía por sí mismo en un header de certificado.
 */
public final class Confirmation {

  private Confirmation() {}

  /** Configuración de DPoP. */
  public static final class DpopConfig {
    private final NonceStore store;
    private final long maxAgeSeconds;
    private final Function<CredentialRequest, String> publicUrl;

    /**
     * Crea la configuración.
     *
     * @param store store de {@code jti} de un solo uso (anti-replay de RFC 9449 §11.1)
     * @param maxAgeSeconds antigüedad máxima y tolerancia a futuro de {@code iat} (default 60)
     * @param publicUrl URL pública absoluta (sin query) contra la que se compara {@code htu}; con
     *     {@code null}, {@code https://<host><ruta>}
     */
    public DpopConfig(
        NonceStore store, long maxAgeSeconds, Function<CredentialRequest, String> publicUrl) {
      if (store == null) {
        throw new GuardianException("INVALID_PARAMS", "el store de jti es obligatorio");
      }
      this.store = store;
      this.maxAgeSeconds = maxAgeSeconds;
      this.publicUrl = publicUrl;
    }
  }

  /** Opciones de verificación de {@code cnf}. */
  public static final class Options {
    private final DpopConfig dpop;
    private final Function<CredentialRequest, String> mtlsThumbprint;

    /**
     * Crea las opciones.
     *
     * @param dpop configuración DPoP o {@code null} (los tokens con {@code jkt} se rechazan)
     * @param mtlsThumbprint función provista por la aplicación que devuelve {@code
     *     b64u(SHA-256(DER))} del certificado cliente de la conexión (o {@code null} si no hay);
     *     {@code null} la función: los tokens con {@code x5t#S256} se rechazan
     */
    public Options(DpopConfig dpop, Function<CredentialRequest, String> mtlsThumbprint) {
      this.dpop = dpop;
      this.mtlsThumbprint = mtlsThumbprint;
    }
  }

  /**
   * Verifica el {@code cnf} de un token ya validado. Sin {@code cnf} no hace nada.
   *
   * @param claims claims del token
   * @param accessToken token presentado (para {@code ath})
   * @param request request entrante
   * @param now segundos Unix actuales
   * @param options configuración o {@code null} (todo {@code cnf} se rechaza)
   * @throws GuardianException {@code TOKEN_BOUND_UNSUPPORTED}, {@code DPOP_*}, {@code
   *     MTLS_NO_CERTIFICATE}, {@code MTLS_KEY_MISMATCH} o {@code STORE_UNAVAILABLE}
   */
  public static void assertConfirmation(
      Map<String, Object> claims,
      String accessToken,
      CredentialRequest request,
      long now,
      Options options) {
    if (!claims.containsKey("cnf")) {
      return;
    }
    Object cnf = claims.get("cnf");
    if (!(cnf instanceof Map)) {
      throw new GuardianException("TOKEN_BOUND_UNSUPPORTED");
    }
    Map<?, ?> m = (Map<?, ?>) cnf;
    Object jkt = m.get("jkt");
    Object x5t = m.get("x5t#S256");
    if (!(jkt instanceof String) && !(x5t instanceof String)) {
      throw new GuardianException("TOKEN_BOUND_UNSUPPORTED");
    }
    if (m.containsKey("jkt")) {
      checkDpop(jkt, accessToken, request, now, options == null ? null : options.dpop);
    }
    if (m.containsKey("x5t#S256")) {
      checkMtls(x5t, request, options == null ? null : options.mtlsThumbprint);
    }
  }

  private static void checkDpop(
      Object jkt, String accessToken, CredentialRequest request, long now, DpopConfig cfg) {
    if (!(jkt instanceof String) || cfg == null) {
      throw new GuardianException("TOKEN_BOUND_UNSUPPORTED");
    }
    int count = request.headerCount("dpop");
    if (count == 0) {
      throw new GuardianException("DPOP_MISSING");
    }
    if (count > 1) {
      throw new GuardianException("DPOP_MULTIPLE");
    }
    String url = cfg.publicUrl != null ? cfg.publicUrl.apply(request) : defaultUrl(request);
    Dpop.Verified v =
        Dpop.verify(
            request.header("dpop"), request.method(), url, now, cfg.maxAgeSeconds, accessToken);
    if (!Bytes.constantTimeEquals(
        v.jkt().getBytes(StandardCharsets.UTF_8),
        ((String) jkt).getBytes(StandardCharsets.UTF_8))) {
      throw new GuardianException("DPOP_KEY_MISMATCH");
    }
    boolean fresh;
    try {
      fresh = cfg.store.putIfAbsent("dpop:" + Dpop.sha256B64u(v.jti()), 2 * cfg.maxAgeSeconds);
    } catch (RuntimeException e) {
      throw new GuardianException("STORE_UNAVAILABLE");
    }
    if (!fresh) {
      throw new GuardianException("DPOP_REPLAYED");
    }
  }

  private static void checkMtls(
      Object x5t, CredentialRequest request, Function<CredentialRequest, String> provider) {
    if (!(x5t instanceof String) || provider == null) {
      throw new GuardianException("TOKEN_BOUND_UNSUPPORTED");
    }
    String presented = provider.apply(request);
    if (presented == null) {
      throw new GuardianException("MTLS_NO_CERTIFICATE");
    }
    if (!Bytes.constantTimeEquals(
        presented.getBytes(StandardCharsets.UTF_8),
        ((String) x5t).getBytes(StandardCharsets.UTF_8))) {
      throw new GuardianException("MTLS_KEY_MISMATCH");
    }
  }

  private static String defaultUrl(CredentialRequest r) {
    String host = r.header("host");
    if (host == null) {
      throw new GuardianException("DPOP_NO_HOST");
    }
    String t = r.target();
    int q = t.indexOf('?');
    return "https://" + host + (q < 0 ? t : t.substring(0, q));
  }
}
