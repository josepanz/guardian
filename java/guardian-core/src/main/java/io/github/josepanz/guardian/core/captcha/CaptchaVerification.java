package io.github.josepanz.guardian.core.captcha;

/** Resultado de una verificación. Sin éxito, los demás datos son {@code null}. */
public final class CaptchaVerification {

  private final boolean success;
  private final boolean failOpen;
  private final String action;
  private final String hostname;
  private final String customData;
  private final String provider;

  private CaptchaVerification(
      boolean success,
      boolean failOpen,
      String action,
      String hostname,
      String customData,
      String provider) {
    this.success = success;
    this.failOpen = failOpen;
    this.action = action;
    this.hostname = hostname;
    this.customData = customData;
    this.provider = provider;
  }

  static CaptchaVerification rejected() {
    return new CaptchaVerification(false, false, null, null, null, null);
  }

  static CaptchaVerification failedOpen() {
    return new CaptchaVerification(true, true, null, null, null, null);
  }

  static CaptchaVerification verified(
      String action, String hostname, String customData, String provider) {
    return new CaptchaVerification(true, false, action, hostname, customData, provider);
  }

  /**
   * Si la solicitud puede pasar.
   *
   * @return {@code true} con verificación correcta o pase por {@code failMode} abierto
   */
  public boolean success() {
    return success;
  }

  /**
   * Pasó sin verificar porque el servidor no respondió.
   *
   * @return {@code true} solo con {@link CaptchaFailMode#OPEN}
   */
  public boolean failOpen() {
    return failOpen;
  }

  /**
   * Acción del token.
   *
   * @return acción o {@code null}
   */
  public String action() {
    return action;
  }

  /**
   * Hostname del token.
   *
   * @return hostname o {@code null}
   */
  public String hostname() {
    return hostname;
  }

  /**
   * {@code cdata} del integrador.
   *
   * @return dato o {@code null}
   */
  public String customData() {
    return customData;
  }

  /**
   * {@code metadata.provider}: {@code local}, {@code turnstile}, {@code hcaptcha} o {@code
   * recaptcha}.
   *
   * @return proveedor o {@code null}
   */
  public String provider() {
    return provider;
  }
}
