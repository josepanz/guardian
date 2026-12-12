package io.github.josepanz.guardian.core;

/**
 * Error base de guardian. Lleva un {@code code} estable (el de las specs, p. ej. {@code BAD_CRC})
 * que sirve para logs y métricas; hacia el exterior los errores deben ser genéricos. El mensaje
 * nunca incluye material secreto. Es no verificada: las excepciones checked se reservan para I/O.
 */
public class GuardianException extends RuntimeException {

  private static final long serialVersionUID = 1L;

  private final String code;

  /**
   * Crea la excepción.
   *
   * @param code código de error de la spec
   */
  public GuardianException(String code) {
    super(code);
    this.code = code;
  }

  /**
   * Crea la excepción con detalle no sensible.
   *
   * @param code código de error de la spec
   * @param detail detalle sin secretos
   */
  public GuardianException(String code, String detail) {
    super(code + ": " + detail);
    this.code = code;
  }

  /**
   * Crea la excepción con causa.
   *
   * @param code código de error de la spec
   * @param detail detalle sin secretos
   * @param cause causa original
   */
  public GuardianException(String code, String detail, Throwable cause) {
    super(code + ": " + detail, cause);
    this.code = code;
  }

  /**
   * Código de error de la spec.
   *
   * @return código estable en mayúsculas con guion bajo
   */
  public String getCode() {
    return code;
  }
}
