package io.github.josepanz.guardian.spring.boot2;

import io.github.josepanz.guardian.core.mode.GuardianEvent;
import io.github.josepanz.guardian.core.mode.GuardianEventLog;
import io.github.josepanz.guardian.core.mode.GuardianMode;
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
 *
 * <p>Con modo {@code SHADOW} las comprobaciones registran el rechazo simulado (ruta {@code
 * method-security}) y responden {@code true}; con {@code OFF} responden {@code true} sin comprobar.
 * Las expresiones nativas de Spring ({@code hasAuthority}, {@code hasRole}) no pasan por acá y
 * siguen aplicándose siempre.
 */
public final class GuardianAuthz {

  private static final String ROUTE = "method-security";

  private final GuardianMode mode;
  private final GuardianEventLog log;

  /** Crea el helper en modo {@code ENFORCE}. */
  public GuardianAuthz() {
    this(GuardianMode.ENFORCE, null);
  }

  /**
   * Crea el helper con modo.
   *
   * @param mode {@code OFF}, {@code SHADOW} o {@code ENFORCE}
   * @param log destino de los eventos de {@code SHADOW} ({@code null} = {@code java.util.logging})
   */
  public GuardianAuthz(GuardianMode mode, GuardianEventLog log) {
    this.mode = mode == null ? GuardianMode.ENFORCE : mode;
    this.log = log == null ? GuardianEventLog.jul() : log;
  }

  /**
   * Scope cubierto por algún {@code SCOPE_} concedido.
   *
   * @param required scope requerido
   * @return {@code true} si hay cobertura
   */
  public boolean hasScope(String required) {
    return decide(Permissions.covers(granted("SCOPE_"), required), "SCOPE_MISSING");
  }

  /**
   * Permiso cubierto por algún {@code PERM_} concedido.
   *
   * @param required permiso requerido
   * @return {@code true} si hay cobertura
   */
  public boolean hasPermission(String required) {
    return decide(Permissions.covers(granted("PERM_"), required), "PERMISSION_DENIED");
  }

  /**
   * Permiso del catálogo de un recurso (gramática ampliada: {@code orders:items:read}, comodín final
   * {@code orders:*}) cubierto por algún {@code PERM_} concedido. La audiencia del token la valida
   * el resource server de Spring (configurá {@code aud} esperado).
   *
   * @param required permiso requerido
   * @return {@code true} si hay cobertura
   */
  public boolean hasResourcePermission(String required) {
    return decide(Permissions.resourceCovers(granted("PERM_"), required), "PERMISSION_DENIED");
  }

  private boolean decide(boolean covered, String reason) {
    if (mode == GuardianMode.ENFORCE) {
      return covered;
    }
    if (mode == GuardianMode.SHADOW) {
      log.log(
          covered
              ? GuardianEvent.allow(GuardianEvent.Check.ACCESS, ROUTE, null, null)
              : GuardianEvent.deny(GuardianEvent.Check.ACCESS, reason, 403, ROUTE, null, null));
    }
    return true;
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
