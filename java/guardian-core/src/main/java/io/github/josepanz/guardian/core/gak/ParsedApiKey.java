package io.github.josepanz.guardian.core.gak;

import io.github.josepanz.guardian.core.crypto.Bytes;

/** Partes de una key con formato y CRC válidos (todavía sin autenticar). */
public final class ParsedApiKey {

  private final String prefix;
  private final String env;
  private final String kid;
  private final char[] secret;
  private final String check;

  ParsedApiKey(String prefix, String env, String kid, char[] secret, String check) {
    this.prefix = prefix;
    this.env = env;
    this.kid = kid;
    this.secret = secret;
    this.check = check;
  }

  /**
   * Prefijo.
   *
   * @return prefijo de la key
   */
  public String prefix() {
    return prefix;
  }

  /**
   * Entorno.
   *
   * @return env de la key
   */
  public String env() {
    return env;
  }

  /**
   * Identificador.
   *
   * @return kid en b62
   */
  public String kid() {
    return kid;
  }

  /**
   * Secreto en b62 (43 caracteres). El llamador debe borrarlo.
   *
   * @return copia del secreto
   */
  public char[] secret() {
    return secret.clone();
  }

  /**
   * CRC.
   *
   * @return check de 6 caracteres b62
   */
  public String check() {
    return check;
  }

  /** Borra el secreto en memoria (best-effort). */
  public void wipe() {
    Bytes.wipe(secret);
  }

  @Override
  public String toString() {
    return "ParsedApiKey[kid=" + kid + ", env=" + env + ", secret=***]";
  }
}
