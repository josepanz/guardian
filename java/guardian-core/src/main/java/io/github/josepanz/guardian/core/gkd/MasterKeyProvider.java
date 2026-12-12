package io.github.josepanz.guardian.core.gkd;

import java.io.IOException;

/**
 * Fuente de {@code ROOT_v} (patrón strategy). Las implementaciones de KMS/Vault se agregan como
 * adapters; el provider {@code pkcs11} está declarado y falla con un mensaje claro hasta la etapa
 * de HSM.
 */
public interface MasterKeyProvider {

  /**
   * Nombre de la fuente ({@code env}, {@code file}, {@code pkcs11}, ...).
   *
   * @return identificador
   */
  String name();

  /**
   * Carga la master key de una versión. El llamador es dueño del arreglo y debe borrarlo.
   *
   * @param version versión
   * @return bytes de la master key (al menos 32)
   * @throws IOException si la fuente no se puede leer
   */
  byte[] load(long version) throws IOException;
}
