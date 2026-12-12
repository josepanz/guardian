package io.github.josepanz.guardian.core.pipeline;

import io.github.josepanz.guardian.core.GuardianException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Pipeline único de credenciales: {@link CredentialExtractor} → {@link CredentialVerifier} → {@link
 * PrincipalResolver}. Es un registry (OCP): sumar un tipo de credencial es registrar un extractor y
 * un verificador, sin tocar esta clase ni el filtro. Fallo cerrado: sin credenciales, con más de
 * una (ambiguo) o con un tipo sin verificador registrado, se rechaza.
 */
public final class CredentialPipeline {

  private final List<CredentialExtractor> extractors;
  private final Map<String, CredentialVerifier> verifiers =
      new HashMap<String, CredentialVerifier>();
  private final PrincipalResolver resolver;

  /**
   * Crea el pipeline.
   *
   * @param extractors extractores, en orden
   * @param verifiers verificadores (uno por tipo)
   * @param resolver armado del principal
   */
  public CredentialPipeline(
      List<CredentialExtractor> extractors,
      List<CredentialVerifier> verifiers,
      PrincipalResolver resolver) {
    this.extractors = Collections.unmodifiableList(new ArrayList<CredentialExtractor>(extractors));
    for (CredentialVerifier v : verifiers) {
      this.verifiers.put(v.type(), v);
    }
    this.resolver = resolver;
  }

  /**
   * Extrae todas las credenciales presentes.
   *
   * @param request request entrante
   * @return lista (posiblemente vacía)
   */
  public List<Credential> extractAll(CredentialRequest request) {
    List<Credential> found = new ArrayList<Credential>();
    for (CredentialExtractor e : extractors) {
      Credential c = e.extract(request);
      if (c != null) {
        found.add(c);
      }
    }
    return found;
  }

  /**
   * Extrae, verifica y resuelve el principal de un request.
   *
   * @param request request entrante
   * @param now segundos Unix actuales
   * @return principal autenticado
   * @throws GuardianException {@code NO_CREDENTIALS}, {@code AMBIGUOUS_CREDENTIALS} o el motivo de
   *     la verificación
   */
  public Principal authenticate(CredentialRequest request, long now) {
    List<Credential> found = extractAll(request);
    try {
      if (found.isEmpty()) {
        throw new GuardianException("NO_CREDENTIALS");
      }
      if (found.size() > 1) {
        throw new GuardianException("AMBIGUOUS_CREDENTIALS");
      }
      return verify(found.get(0), now);
    } finally {
      for (Credential c : found) {
        c.wipe();
      }
    }
  }

  /**
   * Verifica una credencial ya extraída y resuelve el principal (lo usa el {@code
   * AuthenticationProvider} de Spring Security).
   *
   * @param credential credencial extraída
   * @param now segundos Unix actuales
   * @return principal autenticado
   */
  public Principal verify(Credential credential, long now) {
    CredentialVerifier v = verifiers.get(credential.type());
    if (v == null) {
      throw new GuardianException("UNSUPPORTED_CREDENTIAL");
    }
    return resolver.resolve(v.verify(credential, now));
  }

  /**
   * Indica si un rechazo es de infraestructura (responder 503) y no de la credencial (401).
   *
   * @param e excepción del pipeline
   * @return {@code true} para {@code UPSTREAM_UNAVAILABLE} y {@code STORE_UNAVAILABLE}
   */
  public static boolean isUnavailable(GuardianException e) {
    return "UPSTREAM_UNAVAILABLE".equals(e.getCode()) || "STORE_UNAVAILABLE".equals(e.getCode());
  }
}
