package io.github.josepanz.guardian.core.token;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.gkd.Keyring;
import java.util.HashMap;
import java.util.Map;

/**
 * Rotación de refresh tokens con detección de reuso atómica. Referencia en memoria del contrato de
 * {@code UPDATE ... WHERE used_at IS NULL}: el consumo es un único paso sincronizado, así de dos
 * usos concurrentes del mismo token gana uno solo y el otro revoca la familia. En producción el
 * mismo contrato lo da el {@code updateMany} del store.
 */
public final class RefreshRotation {

  private static final class Family {
    private final long createdAt;
    private long lastUse;
    private boolean revoked;

    Family(long createdAt) {
      this.createdAt = createdAt;
      this.lastUse = createdAt;
    }
  }

  private static final class Entry {
    private final String family;
    private boolean used;

    Entry(String family) {
      this.family = family;
    }
  }

  private final Keyring keyring;
  private final long version;
  private final long absoluteTtl;
  private final long idleTtl;
  private final Map<String, Entry> tokens = new HashMap<String, Entry>();
  private final Map<String, Family> families = new HashMap<String, Family>();

  /**
   * Crea la rotación.
   *
   * @param keyring master keys
   * @param version versión con la que se hashean los tokens
   * @param absoluteTtl TTL absoluto de la sesión en segundos
   * @param idleTtl TTL de inactividad en segundos
   */
  public RefreshRotation(Keyring keyring, long version, long absoluteTtl, long idleTtl) {
    this.keyring = keyring;
    this.version = version;
    this.absoluteTtl = absoluteTtl;
    this.idleTtl = idleTtl;
  }

  /**
   * Registra el primer token de una familia (inicio de sesión).
   *
   * @param token token emitido
   * @param familyId familia
   * @param createdAt creación de la sesión en segundos Unix
   */
  public synchronized void register(char[] token, String familyId, long createdAt) {
    tokens.put(RefreshTokens.hash(keyring, version, token), new Entry(familyId));
    if (!families.containsKey(familyId)) {
      families.put(familyId, new Family(createdAt));
    }
  }

  /**
   * Consume {@code token} y registra {@code next} en la misma familia.
   *
   * @param token token presentado
   * @param next token nuevo ya generado
   * @param now segundos Unix
   * @throws GuardianException {@code INVALID_TOKEN}, {@code FAMILY_REVOKED}, {@code EXPIRED} o
   *     {@code REUSE_DETECTED} (en cuyo caso se revoca la familia entera)
   */
  public synchronized void rotate(char[] token, char[] next, long now) {
    Entry e = tokens.get(RefreshTokens.lookupHash(keyring, version, token));
    if (e == null) {
      throw new GuardianException("INVALID_TOKEN");
    }
    Family f = families.get(e.family);
    if (f.revoked) {
      throw new GuardianException("FAMILY_REVOKED");
    }
    if (now - f.createdAt >= absoluteTtl || now - f.lastUse >= idleTtl) {
      throw new GuardianException("EXPIRED");
    }
    if (e.used) {
      f.revoked = true;
      throw new GuardianException("REUSE_DETECTED");
    }
    e.used = true;
    f.lastUse = now;
    tokens.put(RefreshTokens.hash(keyring, version, next), new Entry(e.family));
  }
}
