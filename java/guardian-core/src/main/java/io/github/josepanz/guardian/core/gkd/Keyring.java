package io.github.josepanz.guardian.core.gkd;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.crypto.Bytes;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Conjunto de master keys versionadas con su estado. Centraliza la política de rotación de GKD-1:
 * quien deriva pasa siempre por {@link #deriveForIssue} o {@link #deriveForValidation}. {@code
 * toString} nunca muestra material.
 */
public final class Keyring implements AutoCloseable {

  private final Map<Long, byte[]> roots;
  private final Map<Long, VersionState> states;

  private Keyring(Map<Long, byte[]> roots, Map<Long, VersionState> states) {
    this.roots = roots;
    this.states = states;
  }

  /**
   * Inicia un constructor.
   *
   * @return builder vacío
   */
  public static Builder builder() {
    return new Builder();
  }

  /** Constructor de {@link Keyring}. */
  public static final class Builder {
    private final Map<Long, byte[]> roots = new TreeMap<Long, byte[]>();
    private final Map<Long, VersionState> states = new TreeMap<Long, VersionState>();

    private Builder() {}

    /**
     * Agrega una versión; la clave se copia.
     *
     * @param version versión entre 1 y 2^32 - 1
     * @param root master key de al menos 32 bytes
     * @param state estado de la versión
     * @return this
     */
    public Builder add(long version, byte[] root, VersionState state) {
      if (version < 1 || version > Gkd1.MAX_VERSION) {
        throw new GuardianException("INVALID_VERSION");
      }
      if (root.length < 32) {
        throw new GuardianException("ROOT_TOO_SHORT");
      }
      roots.put(version, root.clone());
      states.put(version, state);
      return this;
    }

    /**
     * Construye el keyring.
     *
     * @return keyring inmutable salvo por {@link Keyring#close()}
     */
    public Keyring build() {
      return new Keyring(new TreeMap<Long, byte[]>(roots), new TreeMap<Long, VersionState>(states));
    }
  }

  /**
   * Estado de una versión.
   *
   * @param version versión
   * @return estado registrado
   * @throws GuardianException {@code UNKNOWN_VERSION} o {@code INVALID_VERSION}
   */
  public VersionState stateOf(long version) {
    if (version < 1 || version > Gkd1.MAX_VERSION) {
      throw new GuardianException("INVALID_VERSION");
    }
    VersionState s = states.get(version);
    if (s == null) {
      throw new GuardianException("UNKNOWN_VERSION");
    }
    return s;
  }

  /**
   * Deriva para emitir o firmar: la versión debe estar {@code active}.
   *
   * @param purpose propósito
   * @param version versión
   * @param segments segmentos {@code tipo:valor}
   * @return clave de 32 bytes (borrarla al terminar)
   */
  public byte[] deriveForIssue(Purpose purpose, long version, String... segments) {
    stateOf(version).requireIssue();
    return Gkd1.derive(roots.get(version), purpose, version, Arrays.asList(segments));
  }

  /**
   * Deriva para validar o descifrar: la versión debe ser {@code active} o {@code verify-only}.
   *
   * @param purpose propósito
   * @param version versión
   * @param segments segmentos {@code tipo:valor}
   * @return clave de 32 bytes (borrarla al terminar)
   */
  public byte[] deriveForValidation(Purpose purpose, long version, String... segments) {
    stateOf(version).requireValidate();
    return Gkd1.derive(roots.get(version), purpose, version, Arrays.asList(segments));
  }

  /**
   * Versiones con las que se puede validar (todas menos {@code retired}), en orden ascendente.
   *
   * @return lista inmutable
   */
  public List<Long> validationVersions() {
    List<Long> out = new ArrayList<Long>();
    for (Map.Entry<Long, VersionState> e : states.entrySet()) {
      if (e.getValue() != VersionState.RETIRED) {
        out.add(e.getKey());
      }
    }
    return Collections.unmodifiableList(out);
  }

  /** Borra (best-effort) todas las master keys en memoria. */
  @Override
  public void close() {
    for (byte[] r : roots.values()) {
      Bytes.wipe(r);
    }
  }

  @Override
  public String toString() {
    return "Keyring[versions=" + states.keySet() + ", material=***]";
  }
}
