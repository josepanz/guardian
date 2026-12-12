package io.github.josepanz.guardian.core.gct;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.codec.B64u;
import io.github.josepanz.guardian.core.codec.Lp;
import io.github.josepanz.guardian.core.crypto.Bytes;
import io.github.josepanz.guardian.core.crypto.Hmac;
import io.github.josepanz.guardian.core.gkd.Keyring;
import io.github.josepanz.guardian.core.gkd.Purpose;
import io.github.josepanz.guardian.core.json.Json;
import java.nio.charset.StandardCharsets;
import java.time.LocalDate;
import java.util.Arrays;
import java.util.Map;

/**
 * GCT-1: token de captcha de un solo uso. La verificación respeta el orden normativo (nada del
 * payload es confiable hasta validar el MAC, salvo {@code v} y {@code sid}); el canje único lo da
 * {@link RedemptionStore}.
 */
public final class Gct1 {

  private Gct1() {}

  /**
   * {@code ipH}: primeros 16 bytes del HMAC con clave por scope y fecha, en b64u.
   *
   * @param keyring master keys
   * @param version versión de la master key
   * @param ip IP en forma textual canónica
   * @param date día UTC {@code yyyy-mm-dd}
   * @return 22 caracteres b64u
   */
  public static String ipHash(Keyring keyring, long version, String ip, String date) {
    byte[] key = keyring.deriveForIssue(Purpose.CAPTCHA, version, "scope:ip");
    return ipHashWith(key, ip, date);
  }

  /**
   * Emite un token (la versión debe estar {@code active}).
   *
   * @param keyring master keys
   * @param payload payload completo
   * @return token {@code gct1.<payload>.<mac>}
   */
  public static String issue(Keyring keyring, CaptchaPayload payload) {
    byte[] key =
        keyring.deriveForIssue(Purpose.CAPTCHA, payload.version(), "site:" + payload.siteId());
    try {
      String payloadB64 = B64u.encode(payload.toJson().getBytes(StandardCharsets.UTF_8));
      byte[] mac = mac(key, payloadB64);
      return "gct1." + payloadB64 + "." + B64u.encode(mac);
    } finally {
      Bytes.wipe(key);
    }
  }

  /**
   * Verifica un token sin canjearlo (previsualización: no marca el {@code cid}).
   *
   * @param keyring master keys
   * @param token token presentado
   * @param expectedSite sitio que canjea
   * @param expectedHost host esperado, o {@code null} si no se exige
   * @param ip IP del cliente en forma canónica, o {@code null} si el servidor no la conoce
   * @param now instante actual en segundos Unix
   * @return el payload verificado
   * @throws GuardianException con el código del primer paso que falla
   */
  public static CaptchaPayload verify(
      Keyring keyring,
      String token,
      String expectedSite,
      String expectedHost,
      String ip,
      long now) {
    String[] parts = token.split("\\.", -1);
    if (parts.length != 3 || !"gct1".equals(parts[0])) {
      throw new GuardianException("BAD_FORMAT");
    }
    byte[] payloadBytes = B64u.decode(parts[1]);
    byte[] macPresented = B64u.decode(parts[2]);
    Map<String, Object> raw;
    try {
      raw = Json.parseObject(new String(payloadBytes, StandardCharsets.UTF_8));
    } catch (GuardianException e) {
      throw new GuardianException("BAD_JSON");
    }
    Object v = raw.get("v");
    Object sid = raw.get("sid");
    if (!(v instanceof Long) || !(sid instanceof String)) {
      throw new GuardianException("BAD_PAYLOAD");
    }
    long version = (Long) v;
    byte[] key = keyring.deriveForValidation(Purpose.CAPTCHA, version, "site:" + sid);
    try {
      if (!Bytes.constantTimeEquals(mac(key, parts[1]), macPresented)) {
        throw new GuardianException("INVALID_MAC");
      }
    } finally {
      Bytes.wipe(key);
    }
    CaptchaPayload p = CaptchaPayload.fromMap(raw, false);
    if (!p.siteId().equals(expectedSite)) {
      throw new GuardianException("SITE_MISMATCH");
    }
    if (p.expiresAt() <= p.issuedAt() || p.expiresAt() - p.issuedAt() > 600) {
      throw new GuardianException("INVALID_TTL");
    }
    if (now >= p.expiresAt()) {
      throw new GuardianException("EXPIRED");
    }
    if (p.issuedAt() > now + 60) {
      throw new GuardianException("NOT_YET_VALID");
    }
    if (expectedHost != null && !expectedHost.equals(p.host())) {
      throw new GuardianException("HOST_MISMATCH");
    }
    if (ip != null) {
      if (p.ipHash().isEmpty()) {
        throw new GuardianException("IP_MISMATCH");
      }
      String date = LocalDate.ofEpochDay(Math.floorDiv(p.issuedAt(), 86400L)).toString();
      byte[] ipKey = keyring.deriveForValidation(Purpose.CAPTCHA, version, "scope:ip");
      String expected = ipHashWith(ipKey, ip, date);
      if (!Bytes.constantTimeEquals(
          expected.getBytes(StandardCharsets.US_ASCII),
          p.ipHash().getBytes(StandardCharsets.UTF_8))) {
        throw new GuardianException("IP_MISMATCH");
      }
    }
    return p;
  }

  /**
   * Verifica y canjea de un solo uso. Si el store falla, el canje falla cerrado.
   *
   * @param keyring master keys
   * @param store registro de canjes
   * @param token token presentado
   * @param expectedSite sitio que canjea
   * @param expectedHost host esperado o {@code null}
   * @param ip IP del cliente o {@code null}
   * @param now instante actual
   * @return payload canjeado
   * @throws GuardianException {@code REPLAYED_CID} si ya se canjeó
   */
  public static CaptchaPayload redeem(
      Keyring keyring,
      RedemptionStore store,
      String token,
      String expectedSite,
      String expectedHost,
      String ip,
      long now) {
    CaptchaPayload p = verify(keyring, token, expectedSite, expectedHost, ip, now);
    if (!store.redeem(p.challengeId(), p.expiresAt())) {
      throw new GuardianException("REPLAYED_CID");
    }
    return p;
  }

  private static byte[] mac(byte[] key, String payloadB64) {
    return Hmac.sha256(
        key,
        "gct1.".getBytes(StandardCharsets.US_ASCII),
        payloadB64.getBytes(StandardCharsets.US_ASCII));
  }

  private static String ipHashWith(byte[] key, String ip, String date) {
    try {
      byte[] mac = Hmac.sha256(key, Lp.builder().lp(ip).lp(date).build());
      return B64u.encode(Arrays.copyOfRange(mac, 0, 16));
    } finally {
      Bytes.wipe(key);
    }
  }
}
