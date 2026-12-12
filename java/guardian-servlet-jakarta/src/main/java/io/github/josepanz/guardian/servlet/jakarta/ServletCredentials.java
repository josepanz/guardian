package io.github.josepanz.guardian.servlet.jakarta;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.pipeline.CredentialRequest;
import jakarta.servlet.http.HttpServletRequest;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.function.Supplier;

/**
 * Adapter de {@link HttpServletRequest} a {@link CredentialRequest}. Lo comparten el {@link
 * GuardianFilter} y el starter de Spring Boot 2, para que haya un único camino de lectura de
 * headers y cuerpo.
 */
public final class ServletCredentials {

  private ServletCredentials() {}

  /**
   * Si el request viene firmado con GRS-1, lee el cuerpo (con tope) y lo repone para el resto de la
   * cadena; si no, devuelve el mismo request.
   *
   * @param request request original
   * @param maxBodyBytes tope del cuerpo
   * @return request apto para firmar y seguir procesándose
   * @throws IOException si falla la lectura
   * @throws GuardianException {@code BODY_TOO_LARGE} si excede el tope
   */
  public static HttpServletRequest withBodyIfSigned(HttpServletRequest request, int maxBodyBytes)
      throws IOException {
    String authz = request.getHeader("Authorization");
    if (authz != null && authz.startsWith("GRS1-")) {
      return new CachedBodyRequest(request, readAll(request.getInputStream(), maxBodyBytes));
    }
    return request;
  }

  /**
   * Vista neutra del request para el pipeline.
   *
   * @param r request (ya envuelto con {@link #withBodyIfSigned} si puede venir firmado)
   * @param maxBodyBytes tope del cuerpo
   * @return vista para el pipeline
   */
  public static CredentialRequest from(final HttpServletRequest r, final int maxBodyBytes) {
    List<String[]> headers = new ArrayList<String[]>();
    Enumeration<String> names = r.getHeaderNames();
    while (names != null && names.hasMoreElements()) {
      String n = names.nextElement();
      Enumeration<String> values = r.getHeaders(n);
      while (values.hasMoreElements()) {
        headers.add(new String[] {n, values.nextElement()});
      }
    }
    String target =
        r.getRequestURI() + (r.getQueryString() == null ? "" : "?" + r.getQueryString());
    Supplier<byte[]> body =
        new Supplier<byte[]>() {
          @Override
          public byte[] get() {
            try {
              return readAll(r.getInputStream(), maxBodyBytes);
            } catch (IOException e) {
              return null;
            }
          }
        };
    Supplier<String> peer =
        new Supplier<String>() {
          @Override
          public String get() {
            return peerCertificateThumbprint(r);
          }
        };
    return new CredentialRequest(r.getMethod(), target, headers, body, r.getRemoteAddr(), peer);
  }

  /**
   * Thumbprint {@code b64u(SHA-256(DER))} del certificado cliente que el contenedor validó en TLS
   * mutuo (atributo estándar del servlet), para la verificación {@code cnf} de RFC 8705. Nunca se
   * lee de un header: un proxy de confianza debe informarlo por una función de la aplicación.
   *
   * @param r request
   * @return thumbprint o {@code null} si la conexión no presentó certificado
   */
  public static String peerCertificateThumbprint(HttpServletRequest r) {
    Object certs = r.getAttribute("jakarta.servlet.request.X509Certificate");
    if (!(certs instanceof java.security.cert.X509Certificate[])) {
      return null;
    }
    java.security.cert.X509Certificate[] chain = (java.security.cert.X509Certificate[]) certs;
    if (chain.length == 0) {
      return null;
    }
    try {
      return io.github.josepanz.guardian.core.codec.B64u.encode(
          java.security.MessageDigest.getInstance("SHA-256").digest(chain[0].getEncoded()));
    } catch (java.security.GeneralSecurityException e) {
      return null;
    }
  }

  static byte[] readAll(InputStream in, int max) throws IOException {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    byte[] buf = new byte[4096];
    int n;
    while ((n = in.read(buf)) > 0) {
      if (out.size() + n > max) {
        throw new GuardianException("BODY_TOO_LARGE");
      }
      out.write(buf, 0, n);
    }
    return out.toByteArray();
  }
}
