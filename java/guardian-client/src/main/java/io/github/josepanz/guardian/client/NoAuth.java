package io.github.josepanz.guardian.client;

/** Estrategia {@code none}: no agrega credenciales (endpoints públicos). */
public final class NoAuth implements AuthStrategy {

  @Override
  public void apply(OutboundRequest request) {
    // sin credenciales por diseño
  }
}
