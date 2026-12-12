package io.github.josepanz.guardian.core.gak;

import io.github.josepanz.guardian.core.crypto.Bytes;

/** API key recién emitida. Se muestra una sola vez; después solo se conoce el {@code hint}. */
public final class GeneratedApiKey {

  private final char[] key;
  private final String kid;

  GeneratedApiKey(char[] key, String kid) {
    this.key = key;
    this.kid = kid;
  }

  /**
   * Key completa {@code prefix_env_kid_secret_check}. El llamador debe borrarla con {@link
   * #wipe()}.
   *
   * @return copia de los caracteres
   */
  public char[] key() {
    return key.clone();
  }

  /**
   * Identificador público de la key.
   *
   * @return kid de 17 caracteres b62
   */
  public String kid() {
    return kid;
  }

  /**
   * Últimos 4 caracteres, lo único que se guarda para mostrar.
   *
   * @return hint
   */
  public String hint() {
    return new String(key, key.length - 4, 4);
  }

  /** Borra la key en memoria (best-effort). */
  public void wipe() {
    Bytes.wipe(key);
  }

  @Override
  public String toString() {
    return "GeneratedApiKey[kid=" + kid + ", key=***]";
  }
}
