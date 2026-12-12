package io.github.josepanz.guardian.core.pipeline;

import java.util.Collection;
import java.util.regex.Pattern;

/**
 * Coincidencia de permisos y scopes {@code recurso:acción} con comodín {@code recurso:*}. Misma
 * semántica que el auth-server: {@code items:*} cubre {@code items:read} pero nunca otro recurso ni
 * un comodín total; un formato inválido no coincide jamás (fallo cerrado).
 */
public final class Permissions {

  private static final Pattern KEY = Pattern.compile("[a-z][a-z0-9-]*:([a-z][a-z0-9-]*|\\*)");

  private Permissions() {}

  /**
   * Un concedido cubre un requerido.
   *
   * @param granted permiso o scope concedido
   * @param required permiso o scope requerido
   * @return {@code true} si coincide
   */
  public static boolean matches(String granted, String required) {
    if (granted == null
        || required == null
        || !KEY.matcher(granted).matches()
        || !KEY.matcher(required).matches()
        || required.endsWith(":*")) {
      return granted != null && granted.equals(required) && KEY.matcher(granted).matches();
    }
    if (granted.equals(required)) {
      return true;
    }
    int g = granted.indexOf(':');
    return granted.substring(g + 1).equals("*")
        && granted.substring(0, g).equals(required.substring(0, required.indexOf(':')));
  }

  /**
   * Algún concedido cubre el requerido.
   *
   * @param granted concedidos
   * @param required requerido
   * @return {@code true} si hay cobertura
   */
  public static boolean covers(Collection<String> granted, String required) {
    for (String g : granted) {
      if (matches(g, required)) {
        return true;
      }
    }
    return false;
  }

  /**
   * Todos los requeridos están cubiertos.
   *
   * @param granted concedidos
   * @param required requeridos
   * @return {@code true} si todos están cubiertos
   */
  public static boolean coversAll(Collection<String> granted, Collection<String> required) {
    for (String r : required) {
      if (!covers(granted, r)) {
        return false;
      }
    }
    return true;
  }
}
