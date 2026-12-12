package io.github.josepanz.guardian.client;

import java.nio.charset.StandardCharsets;

/** Estrategia {@code apiKey}: la key GAK-1 en un header (por defecto {@code x-api-key}). */
public final class ApiKeyAuth implements AuthStrategy {

  private final String header;
  private final byte[] key;

  /**
   * Crea la estrategia con el header por defecto.
   *
   * @param key API key (se copia)
   */
  public ApiKeyAuth(byte[] key) {
    this("x-api-key", key);
  }

  /**
   * Crea la estrategia.
   *
   * @param header nombre del header
   * @param key API key (se copia)
   */
  public ApiKeyAuth(String header, byte[] key) {
    this.header = header;
    this.key = key.clone();
  }

  @Override
  public void apply(OutboundRequest request) {
    request.headers().put(header, new String(key, StandardCharsets.UTF_8));
  }

  @Override
  public String toString() {
    return "ApiKeyAuth[key=***]";
  }
}
