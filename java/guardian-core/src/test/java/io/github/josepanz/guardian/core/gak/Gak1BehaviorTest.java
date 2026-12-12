package io.github.josepanz.guardian.core.gak;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.gkd.Keyring;
import io.github.josepanz.guardian.core.gkd.VersionState;
import org.junit.jupiter.api.Test;

/**
 * GAK-1 con kid aleatorio real: round-trip de emisión y validación, y ausencia de fugas del
 * secreto.
 */
class Gak1BehaviorTest {

  private static final byte[] ROOT = new byte[32];

  private final Keyring keyring = Keyring.builder().add(1, ROOT, VersionState.ACTIVE).build();

  @Test
  void laKeyEmitidaSeParseaYValida() {
    for (int i = 0; i < 20; i++) {
      GeneratedApiKey generated = Gak1.generate(keyring, "gdn", "live", 1, "acme", "c-1", 1);
      ParsedApiKey parsed = Gak1.parse(generated.key(), "gdn");
      assertThat(parsed.kid()).isEqualTo(generated.kid());
      final ApiKeyRecord record =
          new ApiKeyRecord(generated.kid(), "live", 1, "acme", "c-1", 1, "active", null, null);
      ApiKeyValidator validator =
          new ApiKeyValidator(
              keyring,
              "gdn",
              "live",
              new ApiKeyValidator.Registry() {
                @Override
                public ApiKeyRecord find(String kid) {
                  return record;
                }
              });
      assertThat(validator.validate(generated.key(), 1700000000L).generation()).isEqualTo(1);
      assertThat(generated.hint()).hasSize(4);
    }
  }

  @Test
  void reissueMantieneElKidYCambiaElSecretoPorGeneracion() {
    GeneratedApiKey g1 = Gak1.generate(keyring, "gdn", "live", 1, "acme", "c-1", 1);
    GeneratedApiKey same = Gak1.reissue(keyring, "gdn", "live", 1, "acme", "c-1", 1, g1.kid());
    GeneratedApiKey g2 = Gak1.reissue(keyring, "gdn", "live", 1, "acme", "c-1", 2, g1.kid());
    assertThat(same.kid()).isEqualTo(g1.kid());
    assertThat(new String(same.key())).isEqualTo(new String(g1.key()));
    assertThat(g2.kid()).isEqualTo(g1.kid());
    assertThat(new String(g2.key())).isNotEqualTo(new String(g1.key()));
    assertThatThrownBy(() -> Gak1.reissue(keyring, "gdn", "live", 1, "acme", "c-1", 2, "corto"))
        .isInstanceOf(GuardianException.class);
  }

  @Test
  void ningunErrorNiToStringIncluyeElSecreto() {
    GeneratedApiKey generated = Gak1.generate(keyring, "gdn", "live", 1, "acme", "c-1", 1);
    String key = new String(generated.key());
    String secret = key.split("_")[3];
    assertThat(generated.toString()).doesNotContain(secret);
    assertThat(Gak1.parse(generated.key(), null).toString()).doesNotContain(secret);

    char[] tampered = generated.key();
    tampered[tampered.length - 1] = tampered[tampered.length - 1] == 'a' ? 'b' : 'a';
    assertThatThrownBy(() -> Gak1.parse(tampered, "gdn"))
        .isInstanceOf(GuardianException.class)
        .hasMessageNotContaining(secret)
        .hasMessageNotContaining(key);
  }

  @Test
  void laRotacionConGraciaCeroRechazaLaGeneracionAnterior() {
    GeneratedApiKey gen1 = Gak1.generate(keyring, "gdn", "live", 1, "acme", "c-1", 1);
    final ApiKeyRecord rotated =
        new ApiKeyRecord(gen1.kid(), "live", 1, "acme", "c-1", 2, "active", null, 1700000000L);
    ApiKeyValidator validator =
        new ApiKeyValidator(
            keyring,
            "gdn",
            null,
            new ApiKeyValidator.Registry() {
              @Override
              public ApiKeyRecord find(String kid) {
                return rotated;
              }
            });
    // La generación 1 coincide como g-1 pero está fuera de la gracia (now == graceUntil).
    assertThatThrownBy(() -> validator.validate(gen1.key(), 1700000000L))
        .extracting("code")
        .isEqualTo("GENERATION_EXPIRED");
  }
}
