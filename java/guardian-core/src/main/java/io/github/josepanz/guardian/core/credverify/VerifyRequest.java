package io.github.josepanz.guardian.core.credverify;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Pedido ya validado de {@code POST /v1/credentials/verify} (CREDENTIAL-VERIFY §3). Se construye
 * solo con {@link CredentialVerify#checkRequest}, de modo que una instancia siempre es válida.
 * Inmutable; {@code toString} no expone la credencial.
 */
public final class VerifyRequest {

  private final String type;
  private final Map<String, String> fields;
  private final String clientIp;

  VerifyRequest(String type, Map<String, String> fields, String clientIp) {
    this.type = type;
    this.fields = new LinkedHashMap<String, String>(fields);
    this.clientIp = clientIp;
  }

  /**
   * Tipo.
   *
   * @return {@code api_key}, {@code basic} o {@code grs1}
   */
  public String type() {
    return type;
  }

  /**
   * Campo del pedido.
   *
   * @param name {@code credential}, {@code kid}, {@code scheme}, {@code canonical} o {@code
   *     signature}
   * @return valor o {@code null} si no aplica al tipo
   */
  public String field(String name) {
    return fields.get(name);
  }

  /**
   * IP del cliente final.
   *
   * @return literal IP o {@code null}
   */
  public String clientIp() {
    return clientIp;
  }

  /**
   * Cuerpo JSON del pedido.
   *
   * @return JSON en orden {@code type}, campos, {@code client_ip}
   */
  public String toJson() {
    StringBuilder sb = new StringBuilder("{\"type\":");
    sb.append(io.github.josepanz.guardian.core.json.Json.quote(type));
    for (Map.Entry<String, String> e : fields.entrySet()) {
      sb.append(',')
          .append(io.github.josepanz.guardian.core.json.Json.quote(e.getKey()))
          .append(':')
          .append(io.github.josepanz.guardian.core.json.Json.quote(e.getValue()));
    }
    if (clientIp != null) {
      sb.append(",\"client_ip\":")
          .append(io.github.josepanz.guardian.core.json.Json.quote(clientIp));
    }
    return sb.append('}').toString();
  }

  @Override
  public String toString() {
    return "VerifyRequest[" + type + ", ***]";
  }
}
