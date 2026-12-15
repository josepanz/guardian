package io.github.josepanz.guardian.core.mode;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.pipeline.Principal;
import java.util.Arrays;
import java.util.Collections;
import java.util.Set;
import org.junit.jupiter.api.Test;

class GuardianModeTest {

  private static Principal client(String id) {
    return new Principal(
        "api_key",
        id,
        null,
        id,
        Collections.<String>emptySet(),
        Collections.<String>emptySet(),
        null,
        null);
  }

  private static Principal user(String sub, String app) {
    return new Principal(
        "bearer",
        sub,
        null,
        app,
        Collections.<String>emptySet(),
        Collections.<String>emptySet(),
        null,
        null);
  }

  @Test
  void parseModeDefaultsToEnforceAndRejectsGarbage() {
    assertThat(GuardianMode.parse(null)).isEqualTo(GuardianMode.ENFORCE);
    assertThat(GuardianMode.parse("  ")).isEqualTo(GuardianMode.ENFORCE);
    assertThat(GuardianMode.parse(" Shadow ")).isEqualTo(GuardianMode.SHADOW);
    assertThat(GuardianMode.parse("off")).isEqualTo(GuardianMode.OFF);
    assertThatThrownBy(() -> GuardianMode.parse("monitor"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("GUARDIAN_MODE_INVALID");
  }

  @Test
  void allowedClientsFailsClosed() {
    Set<String> list = AllowedClients.parse(Arrays.asList(" svc-a ", "svc-b"));
    assertThat(list).containsExactly("svc-a", "svc-b");
    assertThat(AllowedClients.isAllowed(client("svc-a"), list)).isTrue();
    assertThat(AllowedClients.isAllowed(client("otro"), list)).isFalse();
    // lista vacia explicita = nadie
    Set<String> nobody = AllowedClients.parse(Collections.<String>emptyList());
    assertThat(AllowedClients.isAllowed(client("svc-a"), nobody)).isFalse();
    // un usuario (sub distinto del client_id) nunca pasa, aunque su app este en la lista
    assertThat(AllowedClients.isAllowed(user("u1", "svc-a"), list)).isFalse();
    assertThatThrownBy(() -> AllowedClients.assertAllowed(client("otro"), list))
        .isInstanceOf(GuardianException.class)
        .extracting("code")
        .isEqualTo("CLIENT_NOT_ALLOWED");
  }

  @Test
  void invalidListsThrow() {
    assertThatThrownBy(() -> AllowedClients.parse(null))
        .hasMessage("GUARDIAN_ALLOWED_CLIENTS_INVALID");
    assertThatThrownBy(() -> AllowedClients.parse(Arrays.asList("a", " ")))
        .hasMessage("GUARDIAN_ALLOWED_CLIENTS_INVALID");
    assertThatThrownBy(() -> AllowedClients.parse(Arrays.asList("a", null)))
        .hasMessage("GUARDIAN_ALLOWED_CLIENTS_INVALID");
  }

  @Test
  void eventsSerializeWithoutSecretsAndEscape() {
    GuardianEvent deny =
        GuardianEvent.deny(
            GuardianEvent.Check.ALLOWED_CLIENTS,
            "CLIENT_NOT_ALLOWED",
            403,
            "GET /a\"b",
            "api_key",
            "svc-a");
    assertThat(deny.toJson())
        .isEqualTo(
            "{\"source\":\"guardian\",\"event\":\"shadow\",\"check\":\"allowed-clients\","
                + "\"result\":\"deny\",\"reason\":\"CLIENT_NOT_ALLOWED\",\"status\":403,"
                + "\"route\":\"GET /a\\\"b\",\"credentialType\":\"api_key\",\"clientId\":\"svc-a\"}");
    assertThat(deny.denied()).isTrue();
    GuardianEvent allow = GuardianEvent.allow(GuardianEvent.Check.CAPTCHA, null, null, null);
    assertThat(allow.toString())
        .isEqualTo(
            "{\"source\":\"guardian\",\"event\":\"shadow\",\"check\":\"captcha\","
                + "\"result\":\"allow\",\"route\":\"\"}");
    assertThat(allow.reason()).isNull();
    assertThat(allow.status()).isZero();
  }

  @Test
  void defaultLogDoesNotThrow() {
    GuardianEventLog.jul()
        .log(GuardianEvent.allow(GuardianEvent.Check.ACCESS, "GET /x", null, null));
    GuardianEventLog.jul()
        .log(GuardianEvent.deny(GuardianEvent.Check.ACCESS, "X", 401, "GET /x", null, null));
  }
}
