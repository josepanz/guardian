package io.github.josepanz.guardian.core.pipeline;

/** Paso 3 del pipeline (strategy): arma el {@link Principal} a partir de lo verificado. */
public interface PrincipalResolver {

  /**
   * Resuelve el principal.
   *
   * @param verified credencial verificada
   * @return principal autenticado
   */
  Principal resolve(VerifiedCredential verified);
}
