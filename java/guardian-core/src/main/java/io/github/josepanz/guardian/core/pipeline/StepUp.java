package io.github.josepanz.guardian.core.pipeline;

/**
 * Step-up (RFC 9470): comprueba el {@code acr} mínimo y la frescura de la autenticación del
 * principal y arma el desafío {@code WWW-Authenticate} cuando no alcanzan. Los niveles {@code
 * urn:guardian:acr:N} se ordenan por el sufijo; un {@code acr} desconocido o ausente no cumple
 * ningún mínimo.
 */
public final class StepUp {

  private static final String PREFIX = "urn:guardian:acr:";

  private StepUp() {}

  /**
   * Nivel numérico de un {@code acr}.
   *
   * @param acr valor del claim
   * @return nivel (1 o más) o 0 si es desconocido o ausente
   */
  public static int level(String acr) {
    if (acr == null || !acr.startsWith(PREFIX)) {
      return 0;
    }
    String n = acr.substring(PREFIX.length());
    if (n.isEmpty() || n.length() > 2 || !n.matches("[0-9]+")) {
      return 0;
    }
    return Integer.parseInt(n);
  }

  /**
   * Evalúa el requisito.
   *
   * @param principal principal autenticado
   * @param minAcr {@code acr} mínimo o {@code null}
   * @param maxAgeSeconds antigüedad máxima de {@code auth_time} o {@code null}
   * @param now segundos Unix actuales
   * @return {@code null} si se cumple; si no, el valor del header {@code WWW-Authenticate}
   */
  public static String challengeIfInsufficient(
      Principal principal, String minAcr, Long maxAgeSeconds, long now) {
    boolean acrOk =
        minAcr == null || (level(minAcr) > 0 && level(principal.acr()) >= level(minAcr));
    boolean fresh =
        maxAgeSeconds == null
            || (principal.authTime() != null && now - principal.authTime() <= maxAgeSeconds);
    if (acrOk && fresh) {
      return null;
    }
    StringBuilder sb = new StringBuilder("Bearer error=\"insufficient_user_authentication\"");
    sb.append(
        ", error_description=\"A different authentication level or a more recent authentication"
            + " is required\"");
    if (minAcr != null) {
      sb.append(", acr_values=\"").append(minAcr).append('"');
    }
    if (maxAgeSeconds != null) {
      sb.append(", max_age=\"").append(maxAgeSeconds).append('"');
    }
    return sb.toString();
  }
}
