package io.github.josepanz.guardian.core.pipeline;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Identidad autenticada (usuario o API Client) con sus scopes y permisos. Inmutable. */
public final class Principal {

  private final String credentialType;
  private final String subject;
  private final String tenantId;
  private final String clientId;
  private final Set<String> scopes;
  private final Set<String> permissions;
  private final String acr;
  private final Long authTime;
  private final Map<String, Object> attributes;

  /**
   * Crea el principal.
   *
   * @param credentialType tipo de credencial con el que se autenticó
   * @param subject sujeto
   * @param tenantId tenant o {@code null}
   * @param clientId cliente o {@code null}
   * @param scopes scopes {@code dominio:acción}
   * @param permissions permisos {@code recurso:acción}
   * @param acr nivel de autenticación o {@code null}
   * @param authTime instante de la autenticación del usuario (segundos Unix) o {@code null}
   */
  public Principal(
      String credentialType,
      String subject,
      String tenantId,
      String clientId,
      Set<String> scopes,
      Set<String> permissions,
      String acr,
      Long authTime) {
    this(
        credentialType,
        subject,
        tenantId,
        clientId,
        scopes,
        permissions,
        acr,
        authTime,
        Collections.<String, Object>emptyMap());
  }

  /**
   * Crea el principal con los atributos extensibles del integrador.
   *
   * @param credentialType tipo de credencial con el que se autenticó
   * @param subject sujeto
   * @param tenantId tenant o {@code null}
   * @param clientId cliente o {@code null}
   * @param scopes scopes {@code dominio:acción}
   * @param permissions permisos {@code recurso:acción}
   * @param acr nivel de autenticación o {@code null}
   * @param authTime instante de la autenticación del usuario (segundos Unix) o {@code null}
   * @param attributes atributos del claim {@code ext}: solo valores planos o listas de textos; se
   *     copian, y todo lo demás se descarta
   */
  public Principal(
      String credentialType,
      String subject,
      String tenantId,
      String clientId,
      Set<String> scopes,
      Set<String> permissions,
      String acr,
      Long authTime,
      Map<String, Object> attributes) {
    this.credentialType = credentialType;
    this.subject = subject;
    this.tenantId = tenantId;
    this.clientId = clientId;
    this.scopes = Collections.unmodifiableSet(new LinkedHashSet<String>(scopes));
    this.permissions = Collections.unmodifiableSet(new LinkedHashSet<String>(permissions));
    this.acr = acr;
    this.authTime = authTime;
    this.attributes = Collections.unmodifiableMap(sanitize(attributes));
  }

  private static Map<String, Object> sanitize(Map<String, Object> raw) {
    Map<String, Object> out = new LinkedHashMap<String, Object>();
    if (raw == null) {
      return out;
    }
    for (Map.Entry<String, Object> e : raw.entrySet()) {
      Object v = e.getValue();
      if (e.getKey() != null && e.getKey().matches("[A-Za-z][A-Za-z0-9_-]{0,63}")) {
        if (v instanceof String || v instanceof Boolean) {
          out.put(e.getKey(), v);
        } else if (v instanceof Number) {
          double d = ((Number) v).doubleValue();
          if (!Double.isNaN(d) && !Double.isInfinite(d)) {
            out.put(e.getKey(), v);
          }
        } else if (v instanceof List) {
          List<String> items = new java.util.ArrayList<String>();
          boolean ok = true;
          for (Object item : (List<?>) v) {
            if (item instanceof String) {
              items.add((String) item);
            } else {
              ok = false;
            }
          }
          if (ok) {
            out.put(e.getKey(), Collections.unmodifiableList(items));
          }
        }
      }
    }
    return out;
  }

  /**
   * Tipo de credencial.
   *
   * @return tipo
   */
  public String credentialType() {
    return credentialType;
  }

  /**
   * Sujeto.
   *
   * @return subject
   */
  public String subject() {
    return subject;
  }

  /**
   * Tenant.
   *
   * @return tenant o {@code null}
   */
  public String tenantId() {
    return tenantId;
  }

  /**
   * Cliente.
   *
   * @return client id o {@code null}
   */
  public String clientId() {
    return clientId;
  }

  /**
   * Scopes.
   *
   * @return conjunto inmutable
   */
  public Set<String> scopes() {
    return scopes;
  }

  /**
   * Permisos.
   *
   * @return conjunto inmutable
   */
  public Set<String> permissions() {
    return permissions;
  }

  /**
   * Nivel de autenticación.
   *
   * @return acr o {@code null}
   */
  public String acr() {
    return acr;
  }

  /**
   * Instante de autenticación.
   *
   * @return segundos Unix o {@code null}
   */
  public Long authTime() {
    return authTime;
  }

  /**
   * Atributos extensibles del usuario que guardian emite bajo el claim {@code ext} (solo si el cliente
   * pidió el scope del campo): valores {@code String}, {@code Number}, {@code Boolean} o {@code
   * List<String>}. Los claims estándar no viajan acá: no pueden ser pisados por un atributo.
   *
   * @return mapa inmutable, vacío si el token no trae {@code ext}
   */
  public Map<String, Object> attributes() {
    return attributes;
  }

  /**
   * Atributo de texto.
   *
   * @param name nombre del atributo
   * @return el texto o {@code null} si falta o no es texto
   */
  public String stringAttribute(String name) {
    Object v = attributes.get(name);
    return v instanceof String ? (String) v : null;
  }

  /**
   * Atributo booleano.
   *
   * @param name nombre del atributo
   * @return el valor o {@code null} si falta o no es booleano
   */
  public Boolean booleanAttribute(String name) {
    Object v = attributes.get(name);
    return v instanceof Boolean ? (Boolean) v : null;
  }

  /**
   * Atributo numérico.
   *
   * @param name nombre del atributo
   * @return el número o {@code null} si falta o no es un número
   */
  public Number numberAttribute(String name) {
    Object v = attributes.get(name);
    return v instanceof Number ? (Number) v : null;
  }

  /**
   * Atributo lista de textos.
   *
   * @param name nombre del atributo
   * @return la lista inmutable o {@code null} si falta o no es una lista de textos
   */
  @SuppressWarnings("unchecked")
  public List<String> listAttribute(String name) {
    Object v = attributes.get(name);
    return v instanceof List ? (List<String>) v : null;
  }

  /**
   * Cubre un scope (con comodín {@code dominio:*}).
   *
   * @param required scope requerido
   * @return {@code true} si algún scope concedido lo cubre
   */
  public boolean hasScope(String required) {
    return Permissions.covers(scopes, required);
  }

  /**
   * Cubre un permiso (con comodín {@code recurso:*}).
   *
   * @param required permiso requerido
   * @return {@code true} si algún permiso concedido lo cubre
   */
  public boolean hasPermission(String required) {
    return Permissions.covers(permissions, required);
  }

  /**
   * Cubre un permiso del catálogo de un recurso (gramática ampliada, comodín final por prefijo). La
   * audiencia del token ya la validó el verificador Bearer (obligatoria con JWKS).
   *
   * @param required permiso requerido, p. ej. {@code orders:items:read}
   * @return {@code true} si algún permiso concedido lo cubre
   */
  public boolean hasResourcePermission(String required) {
    return Permissions.resourceCovers(permissions, required);
  }

  @Override
  public String toString() {
    return "Principal[" + credentialType + ", sub=" + subject + ", client=" + clientId + "]";
  }
}
