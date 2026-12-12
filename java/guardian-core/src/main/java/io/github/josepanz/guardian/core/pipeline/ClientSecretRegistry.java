package io.github.josepanz.guardian.core.pipeline;

/**
 * Búsqueda de secretos de cliente por {@code client_id} (SPI: la implementa el integrador sobre su
 * propio almacén; el core no asume ninguno). Debe ejecutar el mismo trabajo exista o no el cliente.
 */
public interface ClientSecretRegistry {

  /**
   * Busca un cliente.
   *
   * @param clientId id presentado
   * @return el registro o {@code null} si no existe
   */
  ClientSecretRecord find(String clientId);
}
