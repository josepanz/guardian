package io.github.josepanz.guardian.core.credverify;

/**
 * Destino de una invalidación por etiqueta (observer): lo implementan las cachés de verificación y
 * lo notifica el {@link io.github.josepanz.guardian.core.feed.RevocationFeed}.
 */
public interface Invalidatable {

  /**
   * Descarta de inmediato todo lo cacheado para esa etiqueta ({@code client_id} o {@code kid}).
   *
   * @param tag etiqueta
   */
  void invalidate(String tag);
}
