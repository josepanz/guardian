package io.github.josepanz.guardian.core.webhook;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.codec.Hex;
import io.github.josepanz.guardian.core.grs.Grs1Key;
import io.github.josepanz.guardian.core.grs.MemoryNonceStore;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * {@link WebhookVerifier} contra entregas firmadas por el código Node (verifyWebhook de
 * {@code @josepanz/guardian-core}): la clave, el cuerpo y el {@code Authorization} de abajo salen
 * de {@code signRequest} de Node con la clave {@code 0x07 x32} y {@code ts=1800000000}.
 */
class WebhookVerifierTest {

  private static final String KEY_HEX =
      "0707070707070707070707070707070707070707070707070707070707070707";
  private static final String KID = "v1.wh_demo";
  private static final long NOW = 1_800_000_000L;
  private static final String ID = "0190a8f0-1c2d-7e3f-8a4b-5c6d7e8f9a0b";
  private static final String BODY =
      "{\"id\":\"0190a8f0-1c2d-7e3f-8a4b-5c6d7e8f9a0b\",\"type\":\"user.created\",\"version\":1,"
          + "\"occurredAt\":\"2026-12-20T10:00:00.000Z\",\"sequence\":7,\"tenant\":\"t123\","
          + "\"data\":{\"id\":\"u1\",\"email\":\"ana@example.com\"}}";

  /** Firma las cinco cabeceras (host, content-type y las tres Guardian-*). */
  private static final String AUTH =
      "GRS1-HMAC-SHA256 kid=v1.wh_demo,ts=1800000000,nonce=OUJHgylAdFByQrBUL3W06A,"
          + "headers=host;content-type;guardian-event-id;guardian-event-type;"
          + "guardian-delivery-attempt,sig=2bCja3hx8nONSkl-ZrE0hFnSXcfN8Wn-uwalcIw6D0A";

  /** Firma solo host y content-type: las cabeceras del evento no están firmadas. */
  private static final String AUTH_UNSIGNED_EVENT_HEADERS =
      "GRS1-HMAC-SHA256 kid=v1.wh_demo,ts=1800000000,nonce=oOQxEoUqzk7Gzaa0_mzGTQ,"
          + "headers=host;content-type,sig=pxovgMqkztPNyIzwneiRH7F09ePize8cFIDsXiGMYro";

  private final MemoryWebhookEventStore events = new MemoryWebhookEventStore(() -> NOW);

  private WebhookVerifier verifier() {
    Map<String, Grs1Key> keys = new HashMap<String, Grs1Key>();
    keys.put(KID, Grs1Key.hmac(Hex.decode(KEY_HEX)));
    return new WebhookVerifier(
        keys,
        300,
        new MemoryNonceStore(() -> NOW),
        events,
        WebhookVerifier.DEFAULT_DEDUPE_TTL_SECONDS);
  }

  private static List<String[]> headers(String authorization, String attempt, String id) {
    List<String[]> h = new ArrayList<String[]>();
    h.add(new String[] {"Host", "app.example.com"});
    h.add(new String[] {"Content-Type", "application/json"});
    h.add(new String[] {"Guardian-Event-Id", id});
    h.add(new String[] {"Guardian-Event-Type", "user.created"});
    h.add(new String[] {"Guardian-Delivery-Attempt", attempt});
    h.add(new String[] {"Authorization", authorization});
    return h;
  }

  private static byte[] bytes(String s) {
    return s.getBytes(StandardCharsets.UTF_8);
  }

  private static void rejects(Runnable call, String code) {
    assertThatThrownBy(call::run)
        .isInstanceOf(GuardianException.class)
        .extracting(e -> ((GuardianException) e).getCode())
        .isEqualTo(code);
  }

  @Test
  void aceptaLaEntregaFirmadaPorNode() {
    VerifiedWebhook out =
        verifier().verify("POST", "/hooks/guardian", headers(AUTH, "3", ID), bytes(BODY), NOW);
    assertThat(out.kid()).isEqualTo(KID);
    assertThat(out.id()).isEqualTo(ID);
    assertThat(out.type()).isEqualTo("user.created");
    assertThat(out.version()).isEqualTo(1L);
    assertThat(out.sequence()).isEqualTo(7L);
    assertThat(out.tenant()).isEqualTo("t123");
    assertThat(out.occurredAt()).isEqualTo("2026-12-20T10:00:00.000Z");
    assertThat(out.attempt()).isEqualTo(3);
    assertThat(out.duplicate()).isFalse();
    assertThat(out.data()).containsEntry("email", "ana@example.com");
  }

  @Test
  void rechazaElCuerpoAlterado() {
    byte[] tampered = bytes(BODY.replace("user.created", "user.deleted"));
    rejects(
        () -> verifier().verify("POST", "/hooks/guardian", headers(AUTH, "3", ID), tampered, NOW),
        "INVALID_SIGNATURE");
  }

  @Test
  void rechazaOtraRutaOMetodo() {
    rejects(
        () -> verifier().verify("POST", "/otra", headers(AUTH, "3", ID), bytes(BODY), NOW),
        "INVALID_SIGNATURE");
    rejects(
        () -> verifier().verify("PUT", "/hooks/guardian", headers(AUTH, "3", ID), bytes(BODY), NOW),
        "INVALID_SIGNATURE");
  }

  @Test
  void rechazaUnaCabeceraDeEventoReetiquetada() {
    rejects(
        () ->
            verifier().verify("POST", "/hooks/guardian", headers(AUTH, "9", ID), bytes(BODY), NOW),
        "INVALID_SIGNATURE");
  }

  @Test
  void rechazaRelojFueraDeTolerancia() {
    rejects(
        () ->
            verifier()
                .verify("POST", "/hooks/guardian", headers(AUTH, "3", ID), bytes(BODY), NOW + 301),
        "TS_OUT_OF_SKEW");
    verifier().verify("POST", "/hooks/guardian", headers(AUTH, "3", ID), bytes(BODY), NOW + 300);
  }

  @Test
  void rechazaUnKidDesconocidoYLaFaltaDeAuthorization() {
    Map<String, Grs1Key> keys = new HashMap<String, Grs1Key>();
    keys.put("otro", Grs1Key.hmac(Hex.decode(KEY_HEX)));
    WebhookVerifier other =
        new WebhookVerifier(keys, 300, new MemoryNonceStore(() -> NOW), events, 60);
    rejects(
        () -> other.verify("POST", "/hooks/guardian", headers(AUTH, "3", ID), bytes(BODY), NOW),
        "UNKNOWN_KID");
    List<String[]> none = headers(AUTH, "3", ID);
    none.remove(none.size() - 1);
    rejects(
        () -> verifier().verify("POST", "/hooks/guardian", none, bytes(BODY), NOW),
        "MISSING_AUTHORIZATION");
  }

  @Test
  void exigeQueLasCabecerasDelEventoVayanFirmadas() {
    rejects(
        () ->
            verifier()
                .verify(
                    "POST",
                    "/hooks/guardian",
                    headers(AUTH_UNSIGNED_EVENT_HEADERS, "3", ID),
                    bytes(BODY),
                    NOW),
        "WEBHOOK_HEADERS_NOT_SIGNED");
  }

  @Test
  void elReplayDelMismoNonceSeRechaza() {
    WebhookVerifier v = verifier();
    v.verify("POST", "/hooks/guardian", headers(AUTH, "3", ID), bytes(BODY), NOW);
    rejects(
        () -> v.verify("POST", "/hooks/guardian", headers(AUTH, "3", ID), bytes(BODY), NOW),
        "REPLAYED_NONCE");
  }

  @Test
  void unaFirmaInvalidaNoConsumeElNonce() {
    WebhookVerifier v = verifier();
    rejects(
        () ->
            v.verify(
                "POST",
                "/hooks/guardian",
                headers(AUTH, "3", ID),
                bytes(BODY.replace("t123", "t999")),
                NOW),
        "INVALID_SIGNATURE");
    assertThat(v.verify("POST", "/hooks/guardian", headers(AUTH, "3", ID), bytes(BODY), NOW).id())
        .isEqualTo(ID);
  }

  @Test
  void elMismoEventoConOtroNonceSeMarcaDuplicadoYSeLibera() {
    // Mismo id de evento recibido dos veces (reintento: nonce nuevo): store de eventos compartido.
    WebhookVerifier v = verifier();
    VerifiedWebhook first =
        v.verify("POST", "/hooks/guardian", headers(AUTH, "3", ID), bytes(BODY), NOW);
    assertThat(first.duplicate()).isFalse();
    assertThat(events.claim(ID, 60)).isFalse();
    first.release();
    assertThat(events.claim(ID, 60)).isTrue();
  }

  @Test
  void rechazaUnaFallaDelStoreDeEventosFallandoCerrado() {
    Map<String, Grs1Key> keys = new HashMap<String, Grs1Key>();
    keys.put(KID, Grs1Key.hmac(Hex.decode(KEY_HEX)));
    WebhookEventStore down =
        new WebhookEventStore() {
          @Override
          public boolean claim(String eventId, long ttlSeconds) {
            throw new IllegalStateException("sin base");
          }

          @Override
          public void release(String eventId) {}
        };
    WebhookVerifier v = new WebhookVerifier(keys, 300, new MemoryNonceStore(() -> NOW), down, 60);
    rejects(
        () -> v.verify("POST", "/hooks/guardian", headers(AUTH, "3", ID), bytes(BODY), NOW),
        "STORE_UNAVAILABLE");
  }
}
