package io.github.josepanz.guardian.client;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * Estrategia {@code composite}: aplica varias en orden (patrón composite). Las que firman (GRS-1)
 * deben ir al final, para que la firma cubra los headers agregados por las anteriores.
 */
public final class CompositeAuth implements AuthStrategy {

  private final List<AuthStrategy> parts;

  /**
   * Crea la composición.
   *
   * @param parts estrategias en orden de aplicación
   */
  public CompositeAuth(AuthStrategy... parts) {
    this.parts = Collections.unmodifiableList(new ArrayList<AuthStrategy>(Arrays.asList(parts)));
  }

  @Override
  public void apply(OutboundRequest request) {
    for (AuthStrategy s : parts) {
      s.apply(request);
    }
  }

  @Override
  public void invalidate() {
    for (AuthStrategy s : parts) {
      s.invalidate();
    }
  }

  @Override
  public boolean refreshable() {
    for (AuthStrategy s : parts) {
      if (s.refreshable()) {
        return true;
      }
    }
    return false;
  }

  @Override
  public boolean needsBody() {
    for (AuthStrategy s : parts) {
      if (s.needsBody()) {
        return true;
      }
    }
    return false;
  }
}
