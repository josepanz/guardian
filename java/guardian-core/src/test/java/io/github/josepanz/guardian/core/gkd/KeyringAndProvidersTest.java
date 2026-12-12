package io.github.josepanz.guardian.core.gkd;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.codec.Hex;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Keyring (rotación y enmascarado) y providers de master key. */
class KeyringAndProvidersTest {

  private static final byte[] ROOT = new byte[32];

  @Test
  void elKeyringAplicaLaPoliticaDeEstados() {
    Keyring kr =
        Keyring.builder()
            .add(1, ROOT, VersionState.RETIRED)
            .add(2, ROOT, VersionState.VERIFY_ONLY)
            .add(3, ROOT, VersionState.ACTIVE)
            .build();
    assertThat(kr.validationVersions()).containsExactly(2L, 3L);
    assertThat(kr.deriveForIssue(Purpose.KEK, 3)).hasSize(32);
    assertThat(kr.deriveForValidation(Purpose.KEK, 2)).hasSize(32);
    assertThatThrownBy(() -> kr.deriveForIssue(Purpose.KEK, 2))
        .extracting("code")
        .isEqualTo("VERSION_NOT_ACTIVE");
    assertThatThrownBy(() -> kr.deriveForValidation(Purpose.KEK, 1))
        .extracting("code")
        .isEqualTo("VERSION_RETIRED");
    assertThatThrownBy(() -> kr.deriveForValidation(Purpose.KEK, 9))
        .extracting("code")
        .isEqualTo("UNKNOWN_VERSION");
  }

  @Test
  void toStringNoMuestraLaRoot() {
    byte[] root = new byte[32];
    root[0] = 0x5a;
    Keyring kr = Keyring.builder().add(1, root, VersionState.ACTIVE).build();
    assertThat(kr.toString()).contains("***").doesNotContain(Hex.encode(root)).doesNotContain("5a");
  }

  @Test
  void claveDeRaizCorta() {
    assertThatThrownBy(() -> Keyring.builder().add(1, new byte[31], VersionState.ACTIVE))
        .extracting("code")
        .isEqualTo("ROOT_TOO_SHORT");
  }

  @Test
  void providerFileLeePorVersionYRechazaLoCorto(@TempDir Path dir) throws IOException {
    byte[] root = new byte[32];
    root[1] = 7;
    Files.write(dir.resolve("root-v1.key"), root);
    Files.write(dir.resolve("root-v2.key"), new byte[8]);
    FileMasterKeyProvider provider = new FileMasterKeyProvider(dir);
    assertThat(provider.load(1)).isEqualTo(root);
    assertThatThrownBy(() -> provider.load(2)).extracting("code").isEqualTo("ROOT_TOO_SHORT");
    assertThatThrownBy(() -> provider.load(3)).extracting("code").isEqualTo("ROOT_NOT_CONFIGURED");
  }

  @Test
  void providerEnvLeeHexYFallaCerradoSiFalta() {
    Map<String, String> env = new HashMap<String, String>();
    env.put("GUARDIAN_ROOT_V1", Hex.encode(new byte[32]));
    EnvMasterKeyProvider provider = new EnvMasterKeyProvider("GUARDIAN_ROOT", env);
    assertThat(provider.load(1)).hasSize(32);
    assertThatThrownBy(() -> provider.load(2)).extracting("code").isEqualTo("ROOT_NOT_CONFIGURED");
  }

  @Test
  void providerPkcs11EstaDeclaradoPeroNoImplementado() {
    assertThatThrownBy(() -> new Pkcs11MasterKeyProvider().load(1))
        .isInstanceOf(GuardianException.class)
        .extracting("code")
        .isEqualTo("NOT_IMPLEMENTED");
  }
}
