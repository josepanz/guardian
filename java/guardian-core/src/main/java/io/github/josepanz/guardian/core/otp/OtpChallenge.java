package io.github.josepanz.guardian.core.otp;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.codec.B64u;
import io.github.josepanz.guardian.core.codec.Lp;
import io.github.josepanz.guardian.core.crypto.Bytes;
import io.github.josepanz.guardian.core.crypto.Hmac;
import io.github.josepanz.guardian.core.gkd.Keyring;
import io.github.josepanz.guardian.core.gkd.Purpose;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.function.LongSupplier;

/**
 * OTP por email y SMS: generación sin sesgo, hash con clave y verificación en el orden normativo.
 * El estado del desafío (intentos, consumo atómico) lo persiste el llamador; aquí solo viven las
 * reglas.
 */
public final class OtpChallenge {

  /** TTL por defecto en segundos. */
  public static final int DEFAULT_TTL = 300;

  /** Intentos máximos por defecto. */
  public static final int DEFAULT_MAX_ATTEMPTS = 5;

  private static final SecureRandom RANDOM = new SecureRandom();
  private static final int MAX_DRAWS = 1000;

  private OtpChallenge() {}

  /** Estado persistido de un desafío. */
  public static final class State {
    private final String hash;
    private final long expiresAt;
    private final int attempts;
    private final int maxAttempts;
    private final boolean consumed;

    /**
     * Crea el estado.
     *
     * @param hash hash guardado del código
     * @param expiresAt expiración en segundos Unix
     * @param attempts intentos ya realizados
     * @param maxAttempts intentos máximos
     * @param consumed si ya se usó
     */
    public State(String hash, long expiresAt, int attempts, int maxAttempts, boolean consumed) {
      this.hash = hash;
      this.expiresAt = expiresAt;
      this.attempts = attempts;
      this.maxAttempts = maxAttempts;
      this.consumed = consumed;
    }
  }

  /**
   * Genera un código con CSPRNG usando rejection sampling (sin sesgo de módulo).
   *
   * @param digits de 6 a 8
   * @return código con ceros a la izquierda (el llamador debe borrarlo)
   */
  public static char[] generateCode(int digits) {
    return generateCode(
        digits,
        new LongSupplier() {
          @Override
          public long getAsLong() {
            return RANDOM.nextInt() & 0xFFFFFFFFL;
          }
        });
  }

  /**
   * Variante con fuente inyectada (un valor {@code -1} indica fuente agotada): solo para vectores.
   */
  static char[] generateCode(int digits, LongSupplier u32) {
    if (digits < 6 || digits > 8) {
      throw new GuardianException("INVALID_PARAMS");
    }
    long mod = 1;
    for (int i = 0; i < digits; i++) {
      mod *= 10;
    }
    long limit = ((1L << 32) / mod) * mod;
    for (int i = 0; i < MAX_DRAWS; i++) {
      long r = u32.getAsLong();
      if (r < 0) {
        break;
      }
      if (r < limit) {
        String s = Long.toString(r % mod);
        char[] out = new char[digits];
        java.util.Arrays.fill(out, '0');
        s.getChars(0, s.length(), out, digits - s.length());
        return out;
      }
    }
    throw new GuardianException("RANDOM_EXHAUSTED");
  }

  /**
   * Hash a guardar: {@code b64u(HMAC-SHA256(SK("otp", v, []), LP(challengeId) || LP(code)))}.
   *
   * @param keyring master keys; la versión debe estar {@code active}
   * @param version versión
   * @param challengeId id único y no adivinable del desafío
   * @param code código
   * @return hash en b64u
   */
  public static String hash(Keyring keyring, long version, String challengeId, char[] code) {
    return hashWith(keyring.deriveForIssue(Purpose.OTP, version), challengeId, code);
  }

  /**
   * Verifica un código en el orden normativo. El llamador incrementa {@code attempts} ante {@code
   * INVALID_CODE} y consume el desafío de forma atómica ante éxito.
   *
   * @param keyring master keys
   * @param version versión con la que se guardó el hash
   * @param challengeId id del desafío
   * @param state estado persistido
   * @param code código presentado
   * @param now segundos Unix
   * @throws GuardianException {@code ALREADY_USED}, {@code TOO_MANY_ATTEMPTS}, {@code EXPIRED} o
   *     {@code INVALID_CODE}
   */
  public static void check(
      Keyring keyring, long version, String challengeId, State state, char[] code, long now) {
    if (state.consumed) {
      throw new GuardianException("ALREADY_USED");
    }
    if (state.attempts >= state.maxAttempts) {
      throw new GuardianException("TOO_MANY_ATTEMPTS");
    }
    if (now >= state.expiresAt) {
      throw new GuardianException("EXPIRED");
    }
    String actual = hashWith(keyring.deriveForValidation(Purpose.OTP, version), challengeId, code);
    if (!Bytes.constantTimeEquals(
        actual.getBytes(StandardCharsets.US_ASCII),
        state.hash.getBytes(StandardCharsets.US_ASCII))) {
      throw new GuardianException("INVALID_CODE");
    }
  }

  /**
   * Cooldown entre reenvíos.
   *
   * @param lastSentAt último envío en segundos Unix
   * @param now ahora
   * @param cooldown cooldown en segundos
   * @throws GuardianException {@code COOLDOWN_ACTIVE}
   */
  public static void checkResend(long lastSentAt, long now, long cooldown) {
    if (now - lastSentAt < cooldown) {
      throw new GuardianException("COOLDOWN_ACTIVE");
    }
  }

  private static String hashWith(byte[] key, String challengeId, char[] code) {
    byte[] codeBytes = new byte[code.length];
    for (int i = 0; i < code.length; i++) {
      codeBytes[i] = (byte) code[i];
    }
    try {
      return B64u.encode(Hmac.sha256(key, Lp.builder().lp(challengeId).lp(codeBytes).build()));
    } finally {
      Bytes.wipe(key);
      Bytes.wipe(codeBytes);
    }
  }
}
