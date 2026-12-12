package io.github.josepanz.guardian.core.grs;

/**
 * Store de nonces para anti-replay (patrón strategy: memoria en desarrollo, Redis {@code SET NX PX}
 * en producción). Si no está disponible debe lanzar una excepción: el verificador falla cerrado con
 * {@code STORE_UNAVAILABLE}.
 */
public interface NonceStore {

  /**
   * Registra la clave si no existía ({@code SET NX}) con el TTL indicado.
   *
   * @param key clave {@code kid:nonce}
   * @param ttlSeconds TTL en segundos
   * @return {@code true} si se registró; {@code false} si ya existía (replay)
   */
  boolean putIfAbsent(String key, long ttlSeconds);
}
