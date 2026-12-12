package io.github.josepanz.guardian.core.gkb;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.audit.AuditEvent;
import io.github.josepanz.guardian.core.audit.AuditSink;
import io.github.josepanz.guardian.core.codec.Hex;
import io.github.josepanz.guardian.core.gkd.Keyring;
import io.github.josepanz.guardian.core.gkd.VersionState;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * Enforcement centralizado de GKB-1: cada rechazo lanza y queda en la auditoría, sin material de la
 * clave.
 */
class Gkb1EnforcementTest {

  private static final byte[] ROOT = new byte[32];

  private final Keyring keyring = Keyring.builder().add(1, ROOT, VersionState.ACTIVE).build();

  @Test
  void unaClaveVerifyOnlyNoPuedeFirmarYElIntentoSeAudita() {
    byte[] key = new byte[32];
    key[0] = 42;
    KeyHeader header =
        new KeyHeader(
            KeyAlgorithm.ED25519,
            KeyUsage.VERIFY,
            KeyMode.VERIFY_ONLY,
            Exportability.NONE,
            1,
            "k1",
            "");
    String block = Gkb1.wrap(keyring, header, key);
    final List<AuditEvent> events = new ArrayList<AuditEvent>();
    AuditSink sink =
        new AuditSink() {
          @Override
          public void record(AuditEvent event) {
            events.add(event);
          }
        };
    UnwrappedKey unwrapped = Gkb1.unwrap(keyring, block, sink, "operador-1");

    assertThatThrownBy(() -> unwrapped.authorize(KeyOperation.SIGN, 0, false))
        .isInstanceOf(GuardianException.class)
        .extracting("code")
        .isEqualTo("USAGE_VIOLATION");
    assertThatThrownBy(() -> unwrapped.authorize(KeyOperation.EXPORT, 0, true))
        .isInstanceOf(GuardianException.class)
        .extracting("code")
        .isEqualTo("EXPORT_DENIED");

    assertThat(events).hasSize(2);
    assertThat(events.get(0).actor()).isEqualTo("operador-1");
    assertThat(events.get(0).kid()).isEqualTo("k1");
    assertThat(events.get(0).reason()).isEqualTo("USAGE_VIOLATION");
    assertThat(events.get(0).kcv()).isEqualTo(Gkb1.kcv(key));
    for (AuditEvent e : events) {
      assertThat(e.toString()).doesNotContain(Hex.encode(key));
    }
    assertThat(unwrapped.toString()).contains("***").doesNotContain(Hex.encode(key));
    assertThat(Hex.encode(unwrapped.authorize(KeyOperation.VERIFY, 0, false)))
        .isEqualTo(Hex.encode(key));
  }

  @Test
  void laExportacionPermitidaTambienSeAudita() {
    byte[] key = new byte[32];
    KeyHeader header =
        new KeyHeader(
            KeyAlgorithm.AES_256, KeyUsage.WRAP, KeyMode.BOTH, Exportability.TRUSTED, 1, "k2", "");
    final List<AuditEvent> events = new ArrayList<AuditEvent>();
    UnwrappedKey unwrapped =
        Gkb1.unwrap(
            keyring,
            Gkb1.wrap(keyring, header, key),
            new AuditSink() {
              @Override
              public void record(AuditEvent event) {
                events.add(event);
              }
            },
            "ceremonia");
    unwrapped.authorize(KeyOperation.EXPORT, 0, true);
    assertThat(events).extracting("action").containsExactly("export");
  }

  @Test
  void ceroLaClaveTrasCerrar() {
    byte[] key = new byte[32];
    key[5] = 9;
    KeyHeader header =
        new KeyHeader(
            KeyAlgorithm.AES_256, KeyUsage.ENCRYPT, KeyMode.BOTH, Exportability.NONE, 1, "k3", "");
    UnwrappedKey unwrapped = Gkb1.unwrap(keyring, Gkb1.wrap(keyring, header, key));
    unwrapped.close();
    assertThat(unwrapped.authorize(KeyOperation.ENCRYPT, 0, false)).containsOnly(0);
  }
}
