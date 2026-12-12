package io.github.josepanz.guardian.client;

import io.github.josepanz.guardian.core.crypto.Bytes;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * Estrategia {@code basic}: {@code Authorization: Basic base64(client_id:secreto)} en cada request.
 */
public final class BasicAuth implements AuthStrategy {

  private final byte[] clientId;
  private final byte[] secret;

  /**
   * Crea la estrategia.
   *
   * @param clientId id del cliente
   * @param secret secreto {@code gcs1_...} (se copia)
   */
  public BasicAuth(String clientId, byte[] secret) {
    this.clientId = clientId.getBytes(StandardCharsets.UTF_8);
    this.secret = secret.clone();
  }

  @Override
  public void apply(OutboundRequest request) {
    ByteArrayOutputStream raw = new ByteArrayOutputStream();
    raw.write(clientId, 0, clientId.length);
    raw.write(':');
    raw.write(secret, 0, secret.length);
    byte[] bytes = raw.toByteArray();
    try {
      request.headers().put("Authorization", "Basic " + Base64.getEncoder().encodeToString(bytes));
    } finally {
      Bytes.wipe(bytes);
    }
  }

  @Override
  public String toString() {
    return "BasicAuth[client=***]";
  }
}
