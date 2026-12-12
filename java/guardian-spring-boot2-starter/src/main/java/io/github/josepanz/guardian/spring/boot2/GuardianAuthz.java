package io.github.josepanz.guardian.spring.boot2;

import io.github.josepanz.guardian.core.pipeline.Permissions;
import java.util.ArrayList;
import java.util.List;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;

/**
 * Helpers para {@code @PreAuthorize("@guardianAuthz.hasScope('items:read')")} con la semántica de
 * comodín de guardian ({@code items:*} cubre {@code items:read}), que {@code hasAuthority} exacto
 * no da.
 */
public final class GuardianAuthz {

  /**
   * Scope cubierto por algún {@code SCOPE_} concedido.
   *
   * @param required scope requerido
   * @return {@code true} si hay cobertura
   */
  public boolean hasScope(String required) {
    return Permissions.covers(granted("SCOPE_"), required);
  }

  /**
   * Permiso cubierto por algún {@code PERM_} concedido.
   *
   * @param required permiso requerido
   * @return {@code true} si hay cobertura
   */
  public boolean hasPermission(String required) {
    return Permissions.covers(granted("PERM_"), required);
  }

  private static List<String> granted(String prefix) {
    List<String> out = new ArrayList<String>();
    Authentication a = SecurityContextHolder.getContext().getAuthentication();
    if (a != null && a.isAuthenticated()) {
      for (GrantedAuthority g : a.getAuthorities()) {
        String s = g.getAuthority();
        if (s != null && s.startsWith(prefix)) {
          out.add(s.substring(prefix.length()));
        }
      }
    }
    return out;
  }
}
