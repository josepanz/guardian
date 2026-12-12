package io.github.josepanz.guardian.core.pipeline;

import io.github.josepanz.guardian.core.crypto.Bytes;

/**
 * Credencial extraída de un request, todavía sin verificar. El valor es un {@code byte[]} (ASCII o
 * UTF-8) para poder borrarlo; {@code toString} no lo expone.
 */
public final class Credential {

  private final String type;
  private final byte[] value;
  private final CredentialRequest request;

  /**
   * Crea la credencial.
   *
   * @param type uno de {@link CredentialType} u otro tipo registrado
   * @param value valor crudo (se copia)
   * @param request request de origen (GRS-1 lo necesita para el canonical)
   */
  public Credential(String type, byte[] value, CredentialRequest request) {
    this.type = type;
    this.value = value.clone();
    this.request = request;
  }

  /**
   * Tipo.
   *
   * @return identificador del tipo
   */
  public String type() {
    return type;
  }

  /**
   * Valor.
   *
   * @return copia de los bytes; el llamador debe borrarla
   */
  public byte[] value() {
    return value.clone();
  }

  /**
   * Request de origen.
   *
   * @return request
   */
  public CredentialRequest request() {
    return request;
  }

  /** Borra el valor en memoria (best-effort). */
  public void wipe() {
    Bytes.wipe(value);
  }

  @Override
  public String toString() {
    return "Credential[" + type + ", value=***]";
  }
}
