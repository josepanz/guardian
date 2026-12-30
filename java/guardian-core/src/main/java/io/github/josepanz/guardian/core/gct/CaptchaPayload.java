package io.github.josepanz.guardian.core.gct;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.json.Json;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;

/**
 * Payload de un token GCT-1: {@code v, sid, cid, kind, lvl, act, host, ipH, iat, exp}. Inmutable.
 */
public final class CaptchaPayload {

  private static final List<String> ORDER =
      Arrays.asList("v", "sid", "cid", "kind", "lvl", "act", "host", "ipH", "iat", "exp");

  private final long version;
  private final String siteId;
  private final String challengeId;
  private final String kind;
  private final long level;
  private final String action;
  private final String host;
  private final String ipHash;
  private final long issuedAt;
  private final long expiresAt;
  private final String customData;

  /**
   * Crea el payload.
   *
   * @param version versión de la master key
   * @param siteId id del sitio
   * @param challengeId id único del desafío
   * @param kind tipo de desafío
   * @param level nivel de la escalera de riesgo
   * @param action acción protegida
   * @param host hostname del sitio
   * @param ipHash {@code ipH} o cadena vacía sin ligadura de IP
   * @param issuedAt emisión, segundos Unix
   * @param expiresAt expiración, segundos Unix
   */
  public CaptchaPayload(
      long version,
      String siteId,
      String challengeId,
      String kind,
      long level,
      String action,
      String host,
      String ipHash,
      long issuedAt,
      long expiresAt) {
    this(
        version, siteId, challengeId, kind, level, action, host, ipHash, issuedAt, expiresAt, null);
  }

  /**
   * Crea el payload con el dato opcional del integrador.
   *
   * @param version versión de la master key
   * @param siteId id del sitio
   * @param challengeId id único del desafío
   * @param kind tipo de desafío
   * @param level nivel de la escalera de riesgo
   * @param action acción protegida
   * @param host hostname del sitio
   * @param ipHash {@code ipH} o cadena vacía sin ligadura de IP
   * @param issuedAt emisión, segundos Unix
   * @param expiresAt expiración, segundos Unix
   * @param customData {@code cdata} (1 a 255 caracteres) o {@code null}
   */
  public CaptchaPayload(
      long version,
      String siteId,
      String challengeId,
      String kind,
      long level,
      String action,
      String host,
      String ipHash,
      long issuedAt,
      long expiresAt,
      String customData) {
    this.customData = customData;
    this.version = version;
    this.siteId = siteId;
    this.challengeId = challengeId;
    this.kind = kind;
    this.level = level;
    this.action = action;
    this.host = host;
    this.ipHash = ipHash;
    this.issuedAt = issuedAt;
    this.expiresAt = expiresAt;
  }

  /**
   * Construye el payload desde un objeto JSON ya parseado, validando que tenga las 10 claves con
   * sus tipos ({@code cid} no vacío) y, como mucho, {@code cdata} al final.
   *
   * @param raw claves y valores ({@code Long} para enteros, {@code String} para cadenas)
   * @param requireOrder si es {@code true} (emisión), las claves deben venir en el orden normativo
   * @return payload
   * @throws GuardianException {@code BAD_PAYLOAD}
   */
  public static CaptchaPayload fromMap(Map<String, Object> raw, boolean requireOrder) {
    List<String> keys = ORDER;
    String customData = null;
    if (raw.containsKey("cdata")) {
      keys = new ArrayList<String>(ORDER);
      keys.add("cdata");
      customData = str(raw.get("cdata"));
      if (customData.isEmpty() || customData.length() > 255) {
        throw new GuardianException("BAD_PAYLOAD");
      }
    }
    if (!raw.keySet().equals(new HashSet<String>(keys))
        || (requireOrder && !new ArrayList<String>(raw.keySet()).equals(keys))) {
      throw new GuardianException("BAD_PAYLOAD");
    }
    String cid = str(raw.get("cid"));
    if (cid.isEmpty()) {
      throw new GuardianException("BAD_PAYLOAD");
    }
    return new CaptchaPayload(
        lng(raw.get("v")),
        str(raw.get("sid")),
        cid,
        str(raw.get("kind")),
        lng(raw.get("lvl")),
        str(raw.get("act")),
        str(raw.get("host")),
        str(raw.get("ipH")),
        lng(raw.get("iat")),
        lng(raw.get("exp")),
        customData);
  }

  /**
   * Dato del integrador.
   *
   * @return {@code cdata} o {@code null}
   */
  public String customData() {
    return customData;
  }

  private static String str(Object o) {
    if (!(o instanceof String)) {
      throw new GuardianException("BAD_PAYLOAD");
    }
    return (String) o;
  }

  private static long lng(Object o) {
    if (!(o instanceof Long)) {
      throw new GuardianException("BAD_PAYLOAD");
    }
    return (Long) o;
  }

  /**
   * Versión de master key.
   *
   * @return {@code v}
   */
  public long version() {
    return version;
  }

  /**
   * Sitio.
   *
   * @return {@code sid}
   */
  public String siteId() {
    return siteId;
  }

  /**
   * Id de desafío (clave del canje único).
   *
   * @return {@code cid}
   */
  public String challengeId() {
    return challengeId;
  }

  /**
   * Tipo de desafío.
   *
   * @return {@code kind}
   */
  public String kind() {
    return kind;
  }

  /**
   * Nivel de riesgo.
   *
   * @return {@code lvl}
   */
  public long level() {
    return level;
  }

  /**
   * Acción protegida.
   *
   * @return {@code act}
   */
  public String action() {
    return action;
  }

  /**
   * Hostname.
   *
   * @return {@code host}
   */
  public String host() {
    return host;
  }

  /**
   * Hash de IP.
   *
   * @return {@code ipH}, vacío si no hay ligadura
   */
  public String ipHash() {
    return ipHash;
  }

  /**
   * Emisión.
   *
   * @return {@code iat}
   */
  public long issuedAt() {
    return issuedAt;
  }

  /**
   * Expiración.
   *
   * @return {@code exp}
   */
  public long expiresAt() {
    return expiresAt;
  }

  /**
   * Serialización normativa: JSON compacto con las 10 claves en orden fijo, UTF-8 sin escapar no
   * ASCII.
   *
   * @return JSON del payload
   */
  public String toJson() {
    return "{\"v\":"
        + version
        + ",\"sid\":"
        + Json.quote(siteId)
        + ",\"cid\":"
        + Json.quote(challengeId)
        + ",\"kind\":"
        + Json.quote(kind)
        + ",\"lvl\":"
        + level
        + ",\"act\":"
        + Json.quote(action)
        + ",\"host\":"
        + Json.quote(host)
        + ",\"ipH\":"
        + Json.quote(ipHash)
        + ",\"iat\":"
        + issuedAt
        + ",\"exp\":"
        + expiresAt
        + (customData == null ? "" : ",\"cdata\":" + Json.quote(customData))
        + "}";
  }
}
