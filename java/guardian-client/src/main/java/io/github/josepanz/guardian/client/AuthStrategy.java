package io.github.josepanz.guardian.client;

/** Cómo se autentica el cliente ante un servicio protegido por guardian (patrón strategy). */
public interface AuthStrategy {

  /**
   * Agrega las credenciales a la request.
   *
   * @param request request a decorar
   * @throws io.github.josepanz.guardian.core.GuardianException si no se pueden obtener
   */
  void apply(OutboundRequest request);

  /** Descarta lo cacheado (p. ej. un token que el servicio rechazó). Por defecto no hace nada. */
  default void invalidate() {}

  /**
   * Indica si reintentar tras invalidar puede dar otro resultado (tokens renovables).
   *
   * @return {@code true} si conviene reintentar una vez ante un 401
   */
  default boolean refreshable() {
    return false;
  }

  /**
   * Indica si la estrategia necesita el cuerpo (firma GRS-1) para aplicarse.
   *
   * @return {@code true} si firma el cuerpo
   */
  default boolean needsBody() {
    return false;
  }
}
