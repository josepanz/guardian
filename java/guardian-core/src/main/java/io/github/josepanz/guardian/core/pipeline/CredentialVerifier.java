package io.github.josepanz.guardian.core.pipeline;

/** Paso 2 del pipeline (strategy): verifica una credencial de un tipo con el core. */
public interface CredentialVerifier {

  /**
   * Tipo que sabe verificar.
   *
   * @return identificador del tipo
   */
  String type();

  /**
   * Verifica.
   *
   * @param credential credencial extraída
   * @param now segundos Unix actuales
   * @return los atributos verificados
   * @throws io.github.josepanz.guardian.core.GuardianException con el motivo del rechazo; hacia
   *     afuera siempre 401 (503 si {@link CredentialPipeline#isUnavailable})
   */
  VerifiedCredential verify(Credential credential, long now);
}
