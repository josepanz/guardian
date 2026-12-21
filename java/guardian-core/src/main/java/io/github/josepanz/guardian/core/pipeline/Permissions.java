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

  /**
   * Permisos de RECURSO (catálogo de la API del integrador, claim {@code permissions} de un token
   * cuyo {@code aud} es ese recurso): 1 a 4 segmentos {@code [a-z0-9_-]}, comodín {@code *} solo
   * como último segmento entero.
   */
  private static final Pattern RESOURCE_KEY =
      Pattern.compile("[a-z][a-z0-9_-]{0,40}(:[a-z0-9_*-]{1,40}){0,3}");

  private Permissions() {}

  /**
   * Formato válido de un permiso de recurso.
   *
   * @param key clave
   * @return {@code true} si es válida
   */
  public static boolean isValidResourceKey(String key) {
    if (key == null || !RESOURCE_KEY.matcher(key).matches()) {
      return false;
    }
    String[] parts = key.split(":", -1);
    for (int i = 0; i < parts.length - 1; i++) {
      if (parts[i].indexOf('*') >= 0) {
        return false;
      }
    }
    String last = parts[parts.length - 1];
    return last.equals("*") || last.indexOf('*') < 0;
  }

  /**
   * Un permiso de recurso concedido cubre uno requerido: igualdad exacta o comodín final por
   * prefijo de segmentos ({@code orders:*} cubre {@code orders:items:read}, nunca {@code
   * ordersx:read}).
   *
   * @param granted permiso concedido
   * @param required permiso requerido
   * @return {@code true} si coincide
   */
  public static boolean resourceMatches(String granted, String required) {
    if (!isValidResourceKey(granted) || !isValidResourceKey(required)) {
      return false;
    }
    if (granted.equals(required)) {
      return true;
    }
    return granted.endsWith(":*")
        && !required.endsWith(":*")
        && required.startsWith(granted.substring(0, granted.length() - 1));
  }

  /**
   * Algún permiso de recurso concedido cubre el requerido.
   *
   * @param granted concedidos
   * @param required requerido
   * @return {@code true} si hay cobertura
   */
  public static boolean resourceCovers(Collection<String> granted, String required) {
    for (String g : granted) {
      if (resourceMatches(g, required)) {
        return true;
      }
    }
    return false;
  }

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
