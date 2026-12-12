package io.github.josepanz.guardian.core.gak;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.crypto.Bytes;
import io.github.josepanz.guardian.core.gkd.Keyring;

/**
 * Validación en capas de GAK-1 (chain of responsibility lineal: de la más barata a la más cara, se
 * corta en el primer fallo). La caché de {@code kid} la aporta el {@link Registry} del llamador; el
 * límite de 60 s para la caché positiva y la prohibición de stale-if-error para keys revocadas son
 * contrato de ese registry.
 */
public final class ApiKeyValidator {

  /** Búsqueda de registros por {@code kid}. */
  public interface Registry {
    /**
     * Busca un registro.
     *
     * @param kid identificador público
     * @return el registro o {@code null} si no existe
     */
    ApiKeyRecord find(String kid);
  }

  private final Keyring keyring;
  private final String prefix;
  private final String expectedEnv;
  private final Registry registry;

  /**
   * Crea el validador.
   *
   * @param keyring master keys
   * @param prefix prefijo configurado
   * @param expectedEnv entorno de este despliegue, o {@code null} para validarlo solo contra el
   *     registro
   * @param registry registro de keys
   */
  public ApiKeyValidator(Keyring keyring, String prefix, String expectedEnv, Registry registry) {
    this.keyring = keyring;
    this.prefix = prefix;
    this.expectedEnv = expectedEnv;
    this.registry = registry;
  }

  /**
   * Valida una key. Hacia el exterior todos los rechazos deben responder igual (401); el código
   * sirve a logs.
   *
   * @param key key presentada
   * @param now instante actual en segundos Unix
   * @return la generación con la que coincidió el secreto
   * @throws GuardianException con el código de la capa que falló
   */
  public ApiKeyValidation validate(char[] key, long now) {
    ParsedApiKey parsed = Gak1.parse(key, prefix); // capas 1 a 3
    try {
      if (expectedEnv != null && !expectedEnv.equals(parsed.env())) {
        throw new GuardianException("ENV_MISMATCH");
      }
      ApiKeyRecord rec = registry.find(parsed.kid());
      if (rec == null || !rec.kid().equals(parsed.kid())) {
        throw new GuardianException("KID_NOT_FOUND");
      }
      if (!rec.env().equals(parsed.env())) {
        throw new GuardianException("ENV_MISMATCH");
      }
      if ("revoked".equals(rec.status())) {
        throw new GuardianException("KEY_REVOKED");
      }
      if (!"active".equals(rec.status())) {
        throw new GuardianException("KEY_INACTIVE");
      }
      if (rec.expiresAt() != null && now >= rec.expiresAt()) {
        throw new GuardianException("KEY_EXPIRED");
      }
      keyring.stateOf(rec.masterKeyVersion()).requireValidate();
      return matchSecret(parsed, rec, now);
    } finally {
      parsed.wipe();
    }
  }

  private ApiKeyValidation matchSecret(ParsedApiKey parsed, ApiKeyRecord rec, long now) {
    char[] presentedChars = parsed.secret();
    byte[] presented = new byte[presentedChars.length];
    for (int i = 0; i < presented.length; i++) {
      presented[i] = (byte) presentedChars[i];
    }
    Bytes.wipe(presentedChars);
    byte[] current = null;
    byte[] previous = null;
    try {
      current =
          Gak1.recomputeSecret(
              keyring,
              rec.masterKeyVersion(),
              rec.tenant(),
              rec.client(),
              rec.generation(),
              rec.kid(),
              rec.env());
      boolean graceOpen = rec.generation() > 1 && rec.graceUntil() != null;
      if (graceOpen) {
        // Se calcula siempre para no filtrar por tiempo cuál generación coincidió.
        previous =
            Gak1.recomputeSecret(
                keyring,
                rec.masterKeyVersion(),
                rec.tenant(),
                rec.client(),
                rec.generation() - 1,
                rec.kid(),
                rec.env());
      }
      boolean matchCurrent = Bytes.constantTimeEquals(presented, current);
      boolean matchPrevious = previous != null && Bytes.constantTimeEquals(presented, previous);
      if (matchCurrent) {
        return new ApiKeyValidation(rec, rec.generation());
      }
      if (matchPrevious) {
        if (now < rec.graceUntil()) {
          return new ApiKeyValidation(rec, rec.generation() - 1);
        }
        throw new GuardianException("GENERATION_EXPIRED");
      }
      throw new GuardianException("INVALID_SECRET");
    } finally {
      Bytes.wipe(presented);
      Bytes.wipe(current);
      Bytes.wipe(previous);
    }
  }

  /** Resultado de una validación exitosa. */
  public static final class ApiKeyValidation {
    private final ApiKeyRecord record;
    private final long generation;

    ApiKeyValidation(ApiKeyRecord record, long generation) {
      this.record = record;
      this.generation = generation;
    }

    /**
     * Registro validado.
     *
     * @return registro
     */
    public ApiKeyRecord record() {
      return record;
    }

    /**
     * Generación con la que coincidió el secreto.
     *
     * @return generación
     */
    public long generation() {
      return generation;
    }
  }
}
