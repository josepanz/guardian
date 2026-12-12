package io.github.josepanz.guardian.core.pq;

import java.util.HashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Política de perfiles por tenant y cliente (spec/PQ-PROFILES §2). Inmutable; se arma con {@link
 * Builder}. Resolución: {@code clients[t][c] ?? tenants[t] ?? default ?? classic}.
 */
public final class PqPolicy {

  private final PqProfile defaultProfile;
  private final Map<String, PqProfile> tenants;
  private final Map<String, Map<String, PqProfile>> clients;

  private PqPolicy(Builder b) {
    this.defaultProfile = b.defaultProfile;
    this.tenants = new HashMap<String, PqProfile>(b.tenants);
    this.clients = new HashMap<String, Map<String, PqProfile>>();
    for (Map.Entry<String, Map<String, PqProfile>> e : b.clients.entrySet()) {
      clients.put(e.getKey(), new HashMap<String, PqProfile>(e.getValue()));
    }
  }

  /**
   * Inicia un constructor; sin nada configurado todo resuelve a {@code classic}.
   *
   * @return constructor
   */
  public static Builder builder() {
    return new Builder();
  }

  /**
   * Resuelve el perfil de un tenant y un cliente.
   *
   * @param tenant tenant (puede ser {@code null})
   * @param client cliente (puede ser {@code null})
   * @return el perfil aplicable
   */
  public PqProfile resolve(String tenant, String client) {
    if (tenant != null && client != null) {
      Map<String, PqProfile> byClient = clients.get(tenant);
      if (byClient != null && byClient.containsKey(client)) {
        return byClient.get(client);
      }
    }
    if (tenant != null && tenants.containsKey(tenant)) {
      return tenants.get(tenant);
    }
    return defaultProfile;
  }

  /** Constructor de {@link PqPolicy}. */
  public static final class Builder {
    private PqProfile defaultProfile = PqProfile.CLASSIC;
    private final Map<String, PqProfile> tenants = new HashMap<String, PqProfile>();
    private final Map<String, Map<String, PqProfile>> clients =
        new HashMap<String, Map<String, PqProfile>>();

    private Builder() {}

    /**
     * Perfil por defecto.
     *
     * @param profile perfil
     * @return este constructor
     */
    public Builder defaultProfile(PqProfile profile) {
      this.defaultProfile = Objects.requireNonNull(profile);
      return this;
    }

    /**
     * Perfil de un tenant.
     *
     * @param tenant tenant
     * @param profile perfil
     * @return este constructor
     */
    public Builder tenant(String tenant, PqProfile profile) {
      tenants.put(Objects.requireNonNull(tenant), Objects.requireNonNull(profile));
      return this;
    }

    /**
     * Perfil de un cliente dentro de un tenant (gana sobre el del tenant).
     *
     * @param tenant tenant
     * @param client cliente
     * @param profile perfil
     * @return este constructor
     */
    public Builder client(String tenant, String client, PqProfile profile) {
      Map<String, PqProfile> m = clients.get(Objects.requireNonNull(tenant));
      if (m == null) {
        m = new HashMap<String, PqProfile>();
        clients.put(tenant, m);
      }
      m.put(Objects.requireNonNull(client), Objects.requireNonNull(profile));
      return this;
    }

    /**
     * Construye la política.
     *
     * @return política inmutable
     */
    public PqPolicy build() {
      return new PqPolicy(this);
    }
  }
}
