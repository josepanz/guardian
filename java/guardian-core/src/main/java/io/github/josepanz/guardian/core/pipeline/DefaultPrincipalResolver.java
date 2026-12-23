package io.github.josepanz.guardian.core.pipeline;

import io.github.josepanz.guardian.core.GuardianException;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Resolver por defecto: lee los claims estándar. {@code scope} (cadena separada por espacios) y
 * {@code scopes} (lista) alimentan los scopes; {@code permissions} (lista), los permisos.
 */
public final class DefaultPrincipalResolver implements PrincipalResolver {

  @Override
  public Principal resolve(VerifiedCredential v) {
    Map<String, Object> a = v.attributes();
    Object sub = a.get("sub");
    if (!(sub instanceof String) || ((String) sub).isEmpty()) {
      throw new GuardianException("MISSING_CLAIM", "sub");
    }
    Set<String> scopes = new LinkedHashSet<String>();
    Object scope = a.get("scope");
    if (scope instanceof String) {
      for (String s : ((String) scope).split(" ")) {
        if (!s.isEmpty()) {
          scopes.add(s);
        }
      }
    }
    addAll(scopes, a.get("scopes"));
    Set<String> permissions = new LinkedHashSet<String>();
    addAll(permissions, a.get("permissions"));
    Object authTime = a.get("auth_time");
    return new Principal(
        v.type(),
        (String) sub,
        text(a.get("tid")),
        text(a.get("client_id")),
        scopes,
        permissions,
        text(a.get("acr")),
        authTime instanceof Long ? (Long) authTime : null,
        extAttributes(a.get("ext")));
  }

  /** Claim {@code ext}: solo un objeto; {@code Principal} descarta lo que no sea plano. */
  @SuppressWarnings("unchecked")
  private static Map<String, Object> extAttributes(Object ext) {
    return ext instanceof Map ? (Map<String, Object>) ext : Collections.<String, Object>emptyMap();
  }

  private static String text(Object o) {
    return o instanceof String ? (String) o : null;
  }

  private static void addAll(Set<String> into, Object list) {
    if (list instanceof List) {
      for (Object o : (List<?>) list) {
        if (o instanceof String) {
          into.add((String) o);
        }
      }
    }
  }
}
