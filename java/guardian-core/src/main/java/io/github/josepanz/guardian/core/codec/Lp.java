package io.github.josepanz.guardian.core.codec;

import io.github.josepanz.guardian.core.GuardianException;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;

/**
 * Constructor de mensajes con {@code LP(x)}: longitud uint16 big-endian más bytes UTF-8 (sin
 * separadores).
 */
public final class Lp {

  private final ByteArrayOutputStream out = new ByteArrayOutputStream();

  private Lp() {}

  /**
   * Inicia un mensaje.
   *
   * @return constructor vacío
   */
  public static Lp builder() {
    return new Lp();
  }

  /**
   * Agrega bytes literales sin prefijo de longitud (p. ej. el marcador ASCII {@code "gkd1"}).
   *
   * @param ascii texto ASCII
   * @return this
   */
  public Lp raw(String ascii) {
    byte[] b = ascii.getBytes(StandardCharsets.US_ASCII);
    out.write(b, 0, b.length);
    return this;
  }

  /**
   * Agrega bytes literales sin prefijo de longitud.
   *
   * @param bytes bytes
   * @return this
   */
  public Lp raw(byte[] bytes) {
    out.write(bytes, 0, bytes.length);
    return this;
  }

  /**
   * Agrega {@code LP(text)}.
   *
   * @param text texto, codificado en UTF-8
   * @return this
   * @throws GuardianException {@code LP_TOO_LONG} si excede 65535 bytes
   */
  public Lp lp(String text) {
    return lp(text.getBytes(StandardCharsets.UTF_8));
  }

  /**
   * Agrega {@code LP(bytes)}.
   *
   * @param bytes contenido
   * @return this
   * @throws GuardianException {@code LP_TOO_LONG} si excede 65535 bytes
   */
  public Lp lp(byte[] bytes) {
    if (bytes.length > 0xFFFF) {
      throw new GuardianException("LP_TOO_LONG");
    }
    out.write((bytes.length >>> 8) & 0xFF);
    out.write(bytes.length & 0xFF);
    out.write(bytes, 0, bytes.length);
    return this;
  }

  /**
   * Resultado.
   *
   * @return copia de los bytes acumulados
   */
  public byte[] build() {
    return out.toByteArray();
  }
}
