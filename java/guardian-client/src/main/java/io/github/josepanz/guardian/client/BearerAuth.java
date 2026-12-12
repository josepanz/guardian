package io.github.josepanz.guardian.client;

import java.util.function.Supplier;

/**
 * Estrategia {@code bearer}: {@code Authorization: Bearer} con un token provisto por el llamador.
 */
public final class BearerAuth implements AuthStrategy {

  private final Supplier<String> token;

  /**
   * Crea la estrategia.
   *
   * @param token proveedor del token vigente (se invoca en cada request)
   */
  public BearerAuth(Supplier<String> token) {
    this.token = token;
  }

  @Override
  public void apply(OutboundRequest request) {
    request.headers().put("Authorization", "Bearer " + token.get());
  }

  @Override
  public String toString() {
    return "BearerAuth[token=***]";
  }
}
