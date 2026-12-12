package io.github.josepanz.guardian.core.pq;

import io.github.josepanz.guardian.core.GuardianException;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * Perfil criptográfico y registro de algoritmos (spec/PQ-PROFILES §2). Patrón: enum registry
 * inmutable; ningún algoritmo queda hardcodeado fuera de este tipo. El perfil por defecto es {@link
 * #CLASSIC}.
 */
public enum PqProfile {
  /** ES256 en JWS compacto; sin KEM. */
  CLASSIC("classic", Arrays.asList(JwsAlg.ES256), Collections.<KemId>emptyList()),
  /** ES256 y ML-DSA-65; KEM X-Wing. */
  HYBRID(
      "hybrid",
      Arrays.asList(JwsAlg.ES256, JwsAlg.ML_DSA_65),
      Collections.singletonList(KemId.XWING)),
  /** ML-DSA-65; KEM ML-KEM-1024. */
  PQ("pq", Arrays.asList(JwsAlg.ML_DSA_65), Collections.singletonList(KemId.MLKEM1024));

  private final String wire;
  private final List<JwsAlg> signatureAlgs;
  private final List<KemId> kemIds;

  PqProfile(String wire, List<JwsAlg> signatureAlgs, List<KemId> kemIds) {
    this.wire = wire;
    this.signatureAlgs = Collections.unmodifiableList(signatureAlgs);
    this.kemIds = Collections.unmodifiableList(kemIds);
  }

  /**
   * Nombre del perfil.
   *
   * @return {@code classic}, {@code hybrid} o {@code pq}
   */
  public String wire() {
    return wire;
  }

  /**
   * Firmas que exige un verificador del perfil, en orden de verificación.
   *
   * @return lista inmutable
   */
  public List<JwsAlg> signatureAlgs() {
    return signatureAlgs;
  }

  /**
   * KEM permitidos para GHE-1; vacío en {@code classic}.
   *
   * @return lista inmutable
   */
  public List<KemId> kemIds() {
    return kemIds;
  }

  /**
   * Parsea el nombre de un perfil.
   *
   * @param text nombre
   * @return el perfil
   * @throws GuardianException {@code UNKNOWN_PROFILE} si no existe
   */
  public static PqProfile parse(String text) {
    for (PqProfile p : values()) {
      if (p.wire.equals(text)) {
        return p;
      }
    }
    throw new GuardianException("UNKNOWN_PROFILE");
  }
}
