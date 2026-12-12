package io.github.josepanz.guardian.servlet.jakarta;

import io.github.josepanz.guardian.core.pipeline.Principal;
import jakarta.servlet.ServletRequest;

/** Nombres de los atributos de request que fija {@link GuardianFilter} y accesos tipados. */
public final class GuardianAttributes {

  /** Atributo con el {@link Principal} autenticado. */
  public static final String PRINCIPAL = "io.github.josepanz.guardian.principal";

  /** Atributo con el {@code Set<String>} de scopes. */
  public static final String SCOPES = "io.github.josepanz.guardian.scopes";

  /** Atributo con el {@code Set<String>} de permisos. */
  public static final String PERMISSIONS = "io.github.josepanz.guardian.permissions";

  private GuardianAttributes() {}

  /**
   * Principal de la request.
   *
   * @param request request ya filtrada
   * @return el principal o {@code null} si la ruta es pública
   */
  public static Principal principal(ServletRequest request) {
    Object p = request.getAttribute(PRINCIPAL);
    return p instanceof Principal ? (Principal) p : null;
  }
}
