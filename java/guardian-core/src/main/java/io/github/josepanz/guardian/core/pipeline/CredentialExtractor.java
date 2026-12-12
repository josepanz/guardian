package io.github.josepanz.guardian.core.pipeline;

/** Paso 1 del pipeline (strategy): lee del request una credencial de un tipo, si está presente. */
public interface CredentialExtractor {

  /**
   * Extrae la credencial.
   *
   * @param request request entrante
   * @return la credencial, o {@code null} si el request no trae una de este tipo
   */
  Credential extract(CredentialRequest request);
}
