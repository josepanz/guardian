package io.github.josepanz.guardian.spring.boot3;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.josepanz.guardian.core.mode.GuardianEvent;
import io.github.josepanz.guardian.core.mode.GuardianMode;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

/**
 * {@link GuardianAuthz}: permisos de RECURSO (catálogo del integrador) con la gramática ampliada,
 * sin levantar contexto de Spring.
 */
class GuardianAuthzTest {

  @AfterEach
  void limpiar() {
    SecurityContextHolder.clearContext();
  }

  private static void como(String... authorities) {
    SecurityContextHolder.getContext()
        .setAuthentication(new TestingAuthenticationToken("u", "n/a", authorities));
  }

  @Test
  void permisoExactoYComodinFinalDelMismoRecurso() {
    como("PERM_orders:items:read", "PERM_billing:*");
    GuardianAuthz authz = new GuardianAuthz();
    assertThat(authz.hasResourcePermission("orders:items:read")).isTrue();
    assertThat(authz.hasResourcePermission("billing:invoices:write")).isTrue();
    assertThat(authz.hasResourcePermission("billing:read")).isTrue();
  }

  @Test
  void nuncaCubreOtroRecursoNiUnPrefijoParecido() {
    como("PERM_orders:*", "PERM_orders:items:read");
    GuardianAuthz authz = new GuardianAuthz();
    assertThat(authz.hasResourcePermission("ordersx:read")).isFalse();
    assertThat(authz.hasResourcePermission("billing:read")).isFalse();
    // un permiso concreto no se comporta como comodín
    como("PERM_orders:items:read");
    assertThat(authz.hasResourcePermission("orders:items:write")).isFalse();
  }

  @Test
  void ignoraAuthoritiesQueNoSonPermYFormatosInvalidos() {
    como("SCOPE_orders:read", "ROLE_ADMIN", "PERM_*:*", "PERM_Orders:read");
    GuardianAuthz authz = new GuardianAuthz();
    assertThat(authz.hasResourcePermission("orders:read")).isFalse();
    assertThat(authz.hasResourcePermission("*:*")).isFalse();
    assertThat(authz.hasPermission("orders:read")).isFalse();
    assertThat(authz.hasScope("orders:read")).isTrue();
  }

  @Test
  void sinAutenticacionNiaunConComodinesRechaza() {
    assertThat(new GuardianAuthz().hasResourcePermission("orders:read")).isFalse();
    como();
    assertThat(new GuardianAuthz().hasResourcePermission("orders:read")).isFalse();
  }

  @Test
  void shadowRegistraElRechazoSimuladoYOffNoComprueba() {
    como("PERM_orders:read");
    List<GuardianEvent> seen = new ArrayList<GuardianEvent>();
    GuardianAuthz shadow = new GuardianAuthz(GuardianMode.SHADOW, seen::add);
    assertThat(shadow.hasResourcePermission("billing:read")).isTrue();
    assertThat(shadow.hasResourcePermission("orders:read")).isTrue();
    assertThat(seen).hasSize(2);
    assertThat(seen.get(0).denied()).isTrue();
    assertThat(seen.get(0).reason()).isEqualTo("PERMISSION_DENIED");
    assertThat(seen.get(1).denied()).isFalse();
    assertThat(new GuardianAuthz(GuardianMode.OFF, null).hasResourcePermission("x:y")).isTrue();
  }
}
