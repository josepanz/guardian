package io.github.josepanz.guardian.core.credverify;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.codec.B64u;
import io.github.josepanz.guardian.core.codec.Lp;
import io.github.josepanz.guardian.core.grs.Grs1;
import io.github.josepanz.guardian.core.json.Json;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Contrato de {@code POST /v1/credentials/verify} (spec/CREDENTIAL-VERIFY.md): validación del
 * pedido (§3.1), TTL (§5.1/§6) y clave de caché (§6). Funciones puras (utility) que reproducen las
 * del core Node, para que las dos puntas apliquen las mismas reglas. Nunca incluyen la credencial
 * en un mensaje de error.
 */
public final class CredentialVerify {

  /** Tope normativo de la caché positiva, en segundos. */
  public static final int MAX_CACHE_TTL_SECONDS = 60;

  private static final Pattern KID = Pattern.compile("[A-Za-z0-9._~-]{1,64}");
  private static final Pattern SIGNATURE = Pattern.compile("[A-Za-z0-9_-]{1,4500}");
  private static final Pattern IPV4_PART = Pattern.compile("0|[1-9][0-9]{0,2}");
  private static final Pattern IPV6_CHARS = Pattern.compile("[0-9A-Fa-f:.]+");
  private static final List<String> SCHEMES =
      Arrays.asList("GRS1-HMAC-SHA256", "GRS1-ES256", "GRS1-ED25519", "GRS1-MLDSA65");

  private CredentialVerify() {}

  /**
   * Valida el cuerpo del pedido en el orden de §3.1.
   *
   * @param body valor JSON ya parseado (objeto) o cualquier otro valor
   * @return pedido tipado
   * @throws GuardianException {@code BAD_TYPE}, {@code UNKNOWN_FIELD}, {@code MISSING_FIELD},
   *     {@code BAD_CREDENTIAL}, {@code BAD_KID}, {@code BAD_SCHEME}, {@code BAD_SIGNATURE}, {@code
   *     BAD_CANONICAL} o {@code BAD_CLIENT_IP}
   */
  public static VerifyRequest checkRequest(Object body) {
    Object type = body instanceof Map ? ((Map<?, ?>) body).get("type") : null;
    List<String> fields = type instanceof String ? fieldsOf((String) type) : null;
    if (fields == null) {
      throw new GuardianException("BAD_TYPE");
    }
    Map<?, ?> map = (Map<?, ?>) body;
    for (Object k : map.keySet()) {
      if (!"type".equals(k) && !"client_ip".equals(k) && !fields.contains(k)) {
        throw new GuardianException("UNKNOWN_FIELD");
      }
    }
    Map<String, String> values = new LinkedHashMap<String, String>();
    for (String f : fields) {
      Object v = map.get(f);
      if (!(v instanceof String)) {
        throw new GuardianException("MISSING_FIELD");
      }
      values.put(f, (String) v);
    }
    String clientIp = null;
    boolean hasIp = map.containsKey("client_ip");
    if ("api_key".equals(type) || "basic".equals(type)) {
      String credential = values.get("credential");
      if (credential.length() < 1 || credential.length() > 4096 || hasControl(credential)) {
        throw new GuardianException("BAD_CREDENTIAL");
      }
    } else {
      if (!KID.matcher(values.get("kid")).matches()) {
        throw new GuardianException("BAD_KID");
      }
      if (!SCHEMES.contains(values.get("scheme"))) {
        throw new GuardianException("BAD_SCHEME");
      }
      String signature = values.get("signature");
      if (!SIGNATURE.matcher(signature).matches() || signature.length() % 4 == 1) {
        throw new GuardianException("BAD_SIGNATURE");
      }
      String canonical = values.get("canonical");
      if (canonical.length() < 1 || canonical.length() > 8192) {
        throw new GuardianException("BAD_CANONICAL");
      }
      Grs1.parseCanonical(canonical);
    }
    if (hasIp) {
      Object ip = map.get("client_ip");
      if (!(ip instanceof String) || !isIpLiteral((String) ip)) {
        throw new GuardianException("BAD_CLIENT_IP");
      }
      clientIp = (String) ip;
    }
    return new VerifyRequest((String) type, values, clientIp);
  }

  /**
   * Valida un cuerpo JSON en texto.
   *
   * @param json cuerpo del pedido
   * @return pedido tipado
   * @throws GuardianException {@code BAD_TYPE} si no es un objeto JSON válido, o el código de
   *     {@link #checkRequest}
   */
  public static VerifyRequest checkRequestJson(String json) {
    Object parsed;
    try {
      parsed = Json.parse(json);
    } catch (GuardianException e) {
      throw new GuardianException("BAD_TYPE");
    }
    return checkRequest(parsed);
  }

  /**
   * {@code cache_ttl} de §5.1/§6: 0 para {@code grs1}, el tope de 60 s y el vencimiento.
   *
   * @param type {@code api_key}, {@code basic} o {@code grs1}
   * @param now segundos Unix actuales
   * @param configuredTtl TTL configurado (se acota a 60)
   * @param exp segundos Unix de vencimiento o {@code null}
   * @return segundos de caché permitidos
   * @throws GuardianException {@code BAD_TYPE} si el tipo no es conocido
   */
  public static int cacheTtl(String type, long now, long configuredTtl, Long exp) {
    if (!"api_key".equals(type) && !"basic".equals(type) && !"grs1".equals(type)) {
      throw new GuardianException("BAD_TYPE");
    }
    long base =
        "grs1".equals(type)
            ? 0
            : Math.min(Math.max(configuredTtl, 0), (long) MAX_CACHE_TTL_SECONDS);
    return (int) (exp == null ? base : Math.min(base, Math.max(0, exp - now)));
  }

  /**
   * Clave de caché de §6: {@code b64u(SHA-256("cv1" || LP(type) || LP(credential)))}.
   *
   * @param type {@code api_key} o {@code basic}
   * @param credential credencial presentada
   * @return clave b64u
   * @throws GuardianException {@code NOT_CACHEABLE} para grs1, {@code BAD_TYPE} si es desconocido
   */
  public static String cacheKey(String type, String credential) {
    if ("grs1".equals(type)) {
      throw new GuardianException("NOT_CACHEABLE");
    }
    if (!"api_key".equals(type) && !"basic".equals(type)) {
      throw new GuardianException("BAD_TYPE");
    }
    try {
      byte[] msg = Lp.builder().raw("cv1").lp(type).lp(credential).build();
      return B64u.encode(MessageDigest.getInstance("SHA-256").digest(msg));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  /**
   * Interpreta la respuesta {@code 200} con {@code active: true}.
   *
   * @param body objeto JSON
   * @param type tipo pedido
   * @return resultado, o {@code null} si no cumple exactamente §5.1 (el RS falla cerrado)
   */
  static VerifyResult parseResult(Map<String, Object> body, String type) {
    if (!Boolean.TRUE.equals(body.get("active")) || !type.equals(body.get("type"))) {
      return null;
    }
    Object clientId = body.get("client_id");
    Object tenant = body.get("tenant");
    Object scopes = body.get("scopes");
    Object exp = body.get("exp");
    Object ttl = body.get("cache_ttl");
    if (!(clientId instanceof String)
        || ((String) clientId).isEmpty()
        || !(tenant instanceof String)
        || !(scopes instanceof List)
        || !(exp == null || exp instanceof Long)
        || !(ttl instanceof Long)) {
      return null;
    }
    List<String> scopeList = new ArrayList<String>();
    for (Object s : (List<?>) scopes) {
      if (!(s instanceof String)) {
        return null;
      }
      scopeList.add((String) s);
    }
    Object sub = body.get("sub");
    Object kid = body.get("kid");
    Object profile = body.get("profile");
    long t = (Long) ttl;
    return new VerifyResult(
        type,
        (String) clientId,
        sub instanceof String ? (String) sub : (String) clientId,
        (String) tenant,
        scopeList,
        kid instanceof String ? (String) kid : null,
        profile instanceof String ? (String) profile : null,
        (Long) exp,
        (int) Math.max(0, Math.min(t, MAX_CACHE_TTL_SECONDS)));
  }

  private static List<String> fieldsOf(String type) {
    if ("api_key".equals(type) || "basic".equals(type)) {
      return Arrays.asList("credential");
    }
    if ("grs1".equals(type)) {
      return Arrays.asList("kid", "scheme", "canonical", "signature");
    }
    return null;
  }

  private static boolean hasControl(String s) {
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      if (c < 0x20 || c == 0x7f) {
        return true;
      }
    }
    return false;
  }

  /**
   * Literal IPv4 o IPv6 sin zona ni máscara; no resuelve nombres.
   *
   * @param ip candidato
   * @return {@code true} si es un literal IP válido
   */
  static boolean isIpLiteral(String ip) {
    if (ip.length() < 1 || ip.length() > 45) {
      return false;
    }
    if (ip.indexOf(':') < 0) {
      String[] parts = ip.split("\\.", -1);
      if (parts.length != 4) {
        return false;
      }
      for (String p : parts) {
        if (!IPV4_PART.matcher(p).matches() || Integer.parseInt(p) > 255) {
          return false;
        }
      }
      return true;
    }
    if (!IPV6_CHARS.matcher(ip).matches()) {
      return false;
    }
    try {
      return InetAddress.getByName(ip) != null; // con ':' es un literal: no consulta DNS
    } catch (UnknownHostException e) {
      return false;
    }
  }
}
