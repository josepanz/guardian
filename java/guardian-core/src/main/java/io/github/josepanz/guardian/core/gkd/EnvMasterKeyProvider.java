package io.github.josepanz.guardian.core.gkd;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.codec.Hex;
import java.util.Locale;
import java.util.Map;
import java.util.logging.Logger;

/**
 * Provider {@code env}: lee {@code <PREFIX>_V<n>} como hex desde el entorno. SOLO desarrollo: deja
 * un warning al crearse. El valor pasa por {@code String} únicamente porque el entorno del proceso
 * ya es texto.
 */
public final class EnvMasterKeyProvider implements MasterKeyProvider {

  private static final Logger LOG = Logger.getLogger(EnvMasterKeyProvider.class.getName());

  private final String prefix;
  private final Map<String, String> env;

  /**
   * Crea el provider.
   *
   * @param prefix prefijo de la variable, p. ej. {@code GUARDIAN_ROOT}
   * @param env entorno (normalmente {@code System.getenv()})
   */
  public EnvMasterKeyProvider(String prefix, Map<String, String> env) {
    this.prefix = prefix;
    this.env = env;
    LOG.warning("MasterKeyProvider 'env' es solo para desarrollo; use file o un KMS en producción");
  }

  @Override
  public String name() {
    return "env";
  }

  @Override
  public byte[] load(long version) {
    String value = env.get(prefix + "_V" + version);
    if (value == null || value.trim().isEmpty()) {
      throw new GuardianException(
          "ROOT_NOT_CONFIGURED", "falta " + prefix.toUpperCase(Locale.ROOT) + "_V" + version);
    }
    byte[] root = Hex.decode(value.trim());
    if (root.length < 32) {
      throw new GuardianException("ROOT_TOO_SHORT");
    }
    return root;
  }
}
