package io.github.josepanz.guardian.core.pipeline;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Resultado de un {@link CredentialVerifier}: el tipo y los atributos autenticados con nombres de
 * claim estándar ({@code sub}, {@code tid}, {@code client_id}, {@code scope}, {@code scopes},
 * {@code permissions}, {@code acr}, {@code auth_time}). Inmutable.
 */
public final class VerifiedCredential {

  private final String type;
  private final Map<String, Object> attributes;

  /**
   * Crea el resultado.
   *
   * @param type tipo de credencial verificada
   * @param attributes atributos (se copian)
   */
  public VerifiedCredential(String type, Map<String, Object> attributes) {
    this.type = type;
    this.attributes = Collections.unmodifiableMap(new LinkedHashMap<String, Object>(attributes));
  }

  /**
   * Tipo.
   *
   * @return tipo
   */
  public String type() {
    return type;
  }

  /**
   * Atributos.
   *
   * @return mapa inmutable
   */
  public Map<String, Object> attributes() {
    return attributes;
  }
}
