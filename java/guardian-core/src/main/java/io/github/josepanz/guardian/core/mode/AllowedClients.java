package io.github.josepanz.guardian.core.mode;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.pipeline.Principal;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Lista de clientes M2M ({@code clientId}) permitidos para una ruta. Fallo cerrado: una lista vacía
 * explícita es "nadie"; una entrada nula o vacía es un error de configuración (nunca degrada a
 * "cualquiera"). Solo pasa una identidad de máquina ({@code sub == client_id}).
 */
public final class AllowedClients {

  private AllowedClients() {}

  /**
   * Valida y normaliza la lista.
   *
   * @param clients ids de cliente (puede ser vacía: nadie)
   * @return conjunto inmutable
   * @throws IllegalArgumentException {@code GUARDIAN_ALLOWED_CLIENTS_INVALID} si la lista o una
   *     entrada es nula o vacía
   */
  public static Set<String> parse(Collection<String> clients) {
    if (clients == null) {
      throw new IllegalArgumentException("GUARDIAN_ALLOWED_CLIENTS_INVALID");
    }
    Set<String> out = new LinkedHashSet<String>();
    for (String c : clients) {
      if (c == null || c.trim().isEmpty()) {
        throw new IllegalArgumentException("GUARDIAN_ALLOWED_CLIENTS_INVALID");
      }
      out.add(c.trim());
    }
    return Collections.unmodifiableSet(out);
  }

  /**
   * Indica si el principal es un cliente M2M de la lista.
   *
   * @param principal identidad autenticada
   * @param allowed lista ya validada con {@link #parse}
   * @return {@code true} si {@code sub == client_id} y el {@code clientId} está en la lista
   */
  public static boolean isAllowed(Principal principal, Set<String> allowed) {
    String clientId = principal.clientId();
    return clientId != null && clientId.equals(principal.subject()) && allowed.contains(clientId);
  }

  /**
   * Como {@link #isAllowed} pero lanza.
   *
   * @param principal identidad autenticada
   * @param allowed lista ya validada
   * @throws GuardianException {@code CLIENT_NOT_ALLOWED} si no está permitida (403 genérico)
   */
  public static void assertAllowed(Principal principal, Set<String> allowed) {
    if (!isAllowed(principal, allowed)) {
      throw new GuardianException("CLIENT_NOT_ALLOWED");
    }
  }
}
