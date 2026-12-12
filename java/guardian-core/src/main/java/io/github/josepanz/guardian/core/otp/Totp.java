package io.github.josepanz.guardian.core.otp;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.crypto.Bytes;
import java.nio.charset.StandardCharsets;

/**
 * TOTP (RFC 6238) con ventana de tolerancia y anti-replay por {@code lastUsedStep}. Funciones
 * puras.
 */
public final class Totp {

  private Totp() {}

  /**
   * Paso de tiempo.
   *
   * @param time segundos Unix
   * @param period largo del paso en segundos, 1 o más
   * @return {@code floor(time / period)}
   */
  public static long step(long time, int period) {
    if (period < 1 || time < 0) {
      throw new GuardianException("INVALID_PARAMS");
    }
    return time / period;
  }

  /**
   * Código TOTP en un instante.
   *
   * @param algorithm función hash
   * @param secret secreto de al menos 16 bytes
   * @param time segundos Unix
   * @param period paso en segundos
   * @param digits 6 u 8
   * @return código
   */
  public static String generate(
      HmacAlgorithm algorithm, byte[] secret, long time, int period, int digits) {
    return Hotp.generate(algorithm, secret, step(time, period), digits);
  }

  /**
   * Valida un código: compara todos los pasos candidatos en tiempo constante y rechaza el replay.
   *
   * @param algorithm función hash
   * @param secret secreto
   * @param digits 6 u 8
   * @param period paso en segundos
   * @param window pasos de tolerancia a cada lado (por defecto 1)
   * @param code código presentado
   * @param now segundos Unix
   * @param lastUsedStep último paso aceptado de este factor, o {@code null}
   * @return el paso que coincidió; el llamador debe persistirlo de forma atómica con la aceptación
   * @throws GuardianException {@code INVALID_CODE_FORMAT}, {@code INVALID_CODE} o {@code
   *     REPLAYED_STEP}
   */
  public static long validate(
      HmacAlgorithm algorithm,
      byte[] secret,
      int digits,
      int period,
      int window,
      String code,
      long now,
      Long lastUsedStep) {
    if (window < 0) {
      throw new GuardianException("INVALID_PARAMS");
    }
    if (code.length() != digits || !isAsciiDigits(code)) {
      throw new GuardianException("INVALID_CODE_FORMAT");
    }
    byte[] presented = code.getBytes(StandardCharsets.US_ASCII);
    long current = step(now, period);
    long matched = -1;
    for (long s = current - window; s <= current + window; s++) {
      if (s < 0) {
        continue;
      }
      byte[] candidate =
          Hotp.generate(algorithm, secret, s, digits).getBytes(StandardCharsets.US_ASCII);
      boolean eq = Bytes.constantTimeEquals(candidate, presented);
      if (eq && matched < 0) {
        matched = s;
      }
    }
    if (matched < 0) {
      throw new GuardianException("INVALID_CODE");
    }
    if (lastUsedStep != null && matched <= lastUsedStep) {
      throw new GuardianException("REPLAYED_STEP");
    }
    return matched;
  }

  private static boolean isAsciiDigits(String s) {
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      if (c < '0' || c > '9') {
        return false;
      }
    }
    return true;
  }
}
