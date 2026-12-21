package io.github.josepanz.guardian.core.webhook;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.grs.Grs1Key;
import io.github.josepanz.guardian.core.grs.Grs1Request;
import io.github.josepanz.guardian.core.grs.Grs1Verifier;
import io.github.josepanz.guardian.core.grs.NonceStore;
import io.github.josepanz.guardian.core.json.Json;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Receptor de webhooks de guardian (espejo de {@code verifyWebhook} de Node). Orden fijo: (1) firma
 * GRS-1 con anti-replay de nonce, (2) las cabeceras {@code Guardian-Event-*} están FIRMADAS y
 * coinciden con el cuerpo, (3) forma del sobre y (4) deduplicación por {@code id}. La entrega es
 * "al menos una vez": el mismo evento puede llegar más de una vez con el MISMO {@code id}.
 *
 * <p>Códigos de error ({@link GuardianException#getCode()}): los de GRS-1 ({@code
 * MISSING_AUTHORIZATION}, {@code UNKNOWN_KID}, {@code TS_OUT_OF_SKEW}, {@code INVALID_SIGNATURE},
 * {@code REPLAYED_NONCE}...), {@code WEBHOOK_HEADERS_NOT_SIGNED}, {@code WEBHOOK_BAD_BODY}, {@code
 * WEBHOOK_EVENT_MISMATCH} y {@code STORE_UNAVAILABLE}. Responder 401 a los de firma, 400 al resto y
 * 503 ante {@code STORE_UNAVAILABLE}.
 */
public final class WebhookVerifier {

  /** TTL por defecto de la deduplicación: 7 días. */
  public static final long DEFAULT_DEDUPE_TTL_SECONDS = 7L * 86_400L;

  private static final String H_ID = "guardian-event-id";
  private static final String H_TYPE = "guardian-event-type";
  private static final String H_ATTEMPT = "guardian-delivery-attempt";
  private static final Pattern UUID =
      Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
  private static final Pattern ATTEMPT = Pattern.compile("[1-9][0-9]{0,8}");

  private final Grs1Verifier grs;
  private final WebhookEventStore events;
  private final long dedupeTtlSeconds;

  /**
   * Crea el receptor.
   *
   * @param keys clave por {@code kid} ({@code v<n>.<endpointId>}); registrar las dos al rotar
   * @param skew tolerancia de reloj en segundos (300 por defecto en guardian)
   * @param nonces anti-replay de nonces (en producción, compartido entre réplicas)
   * @param events deduplicación por id de evento (en producción, compartido entre réplicas)
   * @param dedupeTtlSeconds cuánto se recuerda un id
   */
  public WebhookVerifier(
      Map<String, Grs1Key> keys,
      long skew,
      NonceStore nonces,
      WebhookEventStore events,
      long dedupeTtlSeconds) {
    this.grs = new Grs1Verifier(keys, skew, nonces);
    this.events = events;
    this.dedupeTtlSeconds = dedupeTtlSeconds;
  }

  /**
   * Verifica una entrega y devuelve el evento.
   *
   * @param method método HTTP recibido ({@code POST})
   * @param target request-target tal como llegó: {@code /ruta?query}
   * @param headers pares {@code [nombre, valor]} recibidos (el nombre se normaliza a minúscula)
   * @param body cuerpo CRUDO: la firma cubre su hash
   * @param now segundos Unix actuales
   * @return evento verificado
   * @throws GuardianException con un código estable (ver la documentación de la clase)
   */
  public VerifiedWebhook verify(
      String method, String target, List<String[]> headers, byte[] body, long now) {
    java.util.ArrayList<String[]> lower = new java.util.ArrayList<String[]>();
    for (String[] h : headers) {
      lower.add(new String[] {h[0].toLowerCase(Locale.ROOT), h[1]});
    }
    String authorization = single(lower, "authorization");
    if (authorization == null) {
      throw new GuardianException("MISSING_AUTHORIZATION");
    }
    Grs1Verifier.Parsed parsed = Grs1Verifier.parseAuthorization(authorization);
    // Un evento cuyas cabeceras propias no entran en la firma podría reetiquetarse en tránsito.
    List<String> signed = parsed.headerNames();
    if (!signed.contains(H_ID) || !signed.contains(H_TYPE) || !signed.contains(H_ATTEMPT)) {
      throw new GuardianException("WEBHOOK_HEADERS_NOT_SIGNED");
    }
    Grs1Verifier.Result verified =
        grs.verify(new Grs1Request(method, target, lower, body), authorization, now);
    Map<String, Object> envelope = parseEnvelope(body);
    String attemptText = single(lower, H_ATTEMPT);
    if (!envelope.get("id").equals(single(lower, H_ID))
        || !envelope.get("type").equals(single(lower, H_TYPE))
        || attemptText == null
        || !ATTEMPT.matcher(attemptText).matches()) {
      throw new GuardianException("WEBHOOK_EVENT_MISMATCH");
    }
    boolean first;
    try {
      first = events.claim((String) envelope.get("id"), dedupeTtlSeconds);
    } catch (RuntimeException e) {
      throw new GuardianException("STORE_UNAVAILABLE");
    }
    return new VerifiedWebhook(
        verified.kid(), envelope, Integer.parseInt(attemptText), !first, events);
  }

  /** Valor de una cabecera; {@code null} si falta o está repetida (ambigua: no se acepta). */
  private static String single(List<String[]> headers, String name) {
    String found = null;
    for (String[] h : headers) {
      if (h[0].equals(name)) {
        if (found != null) {
          return null;
        }
        found = h[1];
      }
    }
    return found;
  }

  private static Map<String, Object> parseEnvelope(byte[] body) {
    Map<String, Object> o;
    try {
      String text =
          StandardCharsets.UTF_8
              .newDecoder()
              .onMalformedInput(CodingErrorAction.REPORT)
              .onUnmappableCharacter(CodingErrorAction.REPORT)
              .decode(java.nio.ByteBuffer.wrap(body))
              .toString();
      o = Json.parseObject(text);
    } catch (CharacterCodingException e) {
      throw new GuardianException("WEBHOOK_BAD_BODY");
    } catch (GuardianException e) {
      throw new GuardianException("WEBHOOK_BAD_BODY");
    }
    Object id = o.get("id");
    Object type = o.get("type");
    Object occurredAt = o.get("occurredAt");
    boolean ok =
        id instanceof String
            && UUID.matcher((String) id).matches()
            && type instanceof String
            && !((String) type).isEmpty()
            && o.get("version") instanceof Long
            && occurredAt instanceof String
            && isInstant((String) occurredAt)
            && o.get("sequence") instanceof Long
            && o.get("tenant") instanceof String
            && o.get("data") instanceof Map;
    if (!ok) {
      throw new GuardianException("WEBHOOK_BAD_BODY");
    }
    return o;
  }

  private static boolean isInstant(String text) {
    try {
      Instant.parse(text);
      return true;
    } catch (DateTimeParseException e) {
      return false;
    }
  }
}
