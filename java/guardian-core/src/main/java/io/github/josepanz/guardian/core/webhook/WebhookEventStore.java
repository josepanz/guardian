package io.github.josepanz.guardian.core.webhook;

/**
 * Almacén de deduplicación de eventos de webhook (patrón strategy: memoria en desarrollo, tabla con
 * {@code UNIQUE(event_id)} o Redis {@code SET NX} en producción). Si no está disponible debe lanzar
 * una excepción: el verificador falla cerrado con {@code STORE_UNAVAILABLE}.
 */
public interface WebhookEventStore {

  /**
   * Reserva el id del evento si no estaba.
   *
   * @param eventId id del evento
   * @param ttlSeconds cuánto se recuerda
   * @return {@code true} si era nuevo; {@code false} si ya se había recibido
   */
  boolean claim(String eventId, long ttlSeconds);

  /**
   * Libera el id (si el procesamiento falló y se quiere que el reintento del emisor vuelva a
   * entrar).
   *
   * @param eventId id del evento
   */
  void release(String eventId);
}
