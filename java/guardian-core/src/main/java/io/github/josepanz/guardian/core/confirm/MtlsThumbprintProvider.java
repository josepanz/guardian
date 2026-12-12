package io.github.josepanz.guardian.core.confirm;

import io.github.josepanz.guardian.core.pipeline.CredentialRequest;

/**
 * Origen del thumbprint del certificado cliente de la conexión (RFC 8705): lo provee la aplicación
 * (TLS terminado en el propio contenedor o un proxy de confianza cuyo header ella valida). El
 * adapter nunca confía por sí mismo en un header de certificado.
 */
@FunctionalInterface
public interface MtlsThumbprintProvider {

  /**
   * Thumbprint del certificado cliente.
   *
   * @param request request entrante
   * @return {@code b64u(SHA-256(DER))} o {@code null} si la conexión no presentó certificado
   */
  String thumbprint(CredentialRequest request);

  /**
   * Usa el certificado que el contenedor entrega en la request ({@link
   * CredentialRequest#peerCertificateThumbprint()}), es decir, TLS mutuo terminado en la propia
   * aplicación.
   *
   * @return proveedor
   */
  static MtlsThumbprintProvider fromContainer() {
    return new MtlsThumbprintProvider() {
      @Override
      public String thumbprint(CredentialRequest request) {
        return request.peerCertificateThumbprint();
      }
    };
  }
}
