package io.github.josepanz.guardian.core.gkd;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.crypto.Bytes;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Provider {@code file}: un archivo binario por versión, {@code <dir>/root-v<n>.key}, con los bytes
 * crudos de la master key. Es el único provider concreto no-dev; el permiso del archivo es
 * responsabilidad del despliegue.
 */
public final class FileMasterKeyProvider implements MasterKeyProvider {

  private final Path directory;

  /**
   * Crea el provider.
   *
   * @param directory carpeta con los archivos de master key
   */
  public FileMasterKeyProvider(Path directory) {
    this.directory = directory;
  }

  @Override
  public String name() {
    return "file";
  }

  @Override
  public byte[] load(long version) throws IOException {
    Path file = directory.resolve("root-v" + version + ".key");
    if (!Files.isRegularFile(file)) {
      throw new GuardianException("ROOT_NOT_CONFIGURED", "no existe " + file.getFileName());
    }
    byte[] root = Files.readAllBytes(file);
    if (root.length < 32) {
      Bytes.wipe(root);
      throw new GuardianException("ROOT_TOO_SHORT");
    }
    return root;
  }
}
