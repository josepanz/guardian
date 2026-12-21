package io.github.josepanz.guardian.core.webhook;

import java.util.Collections;
import java.util.Map;

/** Entrega de webhook verificada: firma GRS-1, cabeceras firmadas y sobre del evento. */
public final class VerifiedWebhook {

  private final String kid;
  private final String id;
  private final String type;
  private final long version;
  private final String occurredAt;
  private final long sequence;
  private final String tenant;
  private final Map<String, Object> data;
  private final int attempt;
  private final boolean duplicate;
  private final WebhookEventStore store;

  VerifiedWebhook(
      String kid,
      Map<String, Object> envelope,
      int attempt,
      boolean duplicate,
      WebhookEventStore store) {
    this.kid = kid;
    this.id = (String) envelope.get("id");
    this.type = (String) envelope.get("type");
    this.version = ((Long) envelope.get("version")).longValue();
    this.occurredAt = (String) envelope.get("occurredAt");
    this.sequence = ((Long) envelope.get("sequence")).longValue();
    this.tenant = (String) envelope.get("tenant");
    @SuppressWarnings("unchecked")
    Map<String, Object> payload = (Map<String, Object>) envelope.get("data");
    this.data = Collections.unmodifiableMap(payload);
    this.attempt = attempt;
    this.duplicate = duplicate;
    this.store = store;
  }

  /**
   * Kid que firmó.
   *
   * @return {@code v<versión>.<endpointId>}
   */
  public String kid() {
    return kid;
  }

  /**
   * Id del evento: estable entre reintentos y reentregas.
   *
   * @return UUID del evento
   */
  public String id() {
    return id;
  }

  /**
   * Tipo del evento.
   *
   * @return p. ej. {@code user.created}
   */
  public String type() {
    return type;
  }

  /**
   * Versión del esquema de {@code data} de este tipo.
   *
   * @return versión
   */
  public long version() {
    return version;
  }

  /**
   * Momento del cambio.
   *
   * @return ISO 8601 UTC
   */
  public String occurredAt() {
    return occurredAt;
  }

  /**
   * Posición de emisión (monótona, con huecos).
   *
   * @return secuencia
   */
  public long sequence() {
    return sequence;
  }

  /**
   * Tenant del evento.
   *
   * @return {@code publicId} del tenant
   */
  public String tenant() {
    return tenant;
  }

  /**
   * Datos del evento.
   *
   * @return mapa inmutable (valores según {@code Json.parse})
   */
  public Map<String, Object> data() {
    return data;
  }

  /**
   * Número de intento de ESTA entrega.
   *
   * @return 1, 2...
   */
  public int attempt() {
    return attempt;
  }

  /**
   * Si ese id ya se había recibido: responder 2xx y no procesarlo otra vez.
   *
   * @return {@code true} si es un duplicado
   */
  public boolean duplicate() {
    return duplicate;
  }

  /**
   * Libera el id si el procesamiento falló y se quiere que el reintento del emisor vuelva a entrar.
   */
  public void release() {
    store.release(id);
  }
}
