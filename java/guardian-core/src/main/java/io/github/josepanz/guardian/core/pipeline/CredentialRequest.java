package io.github.josepanz.guardian.core.pipeline;

import io.github.josepanz.guardian.core.GuardianException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.function.Supplier;

/**
 * Vista neutra de un request entrante (adapter): los módulos servlet y Spring la construyen y el
 * core no conoce ninguna API de contenedor. El cuerpo se pide perezosamente porque solo GRS-1 lo
 * necesita.
 */
public final class CredentialRequest {

  private final String method;
  private final String target;
  private final List<String[]> headers;
  private final Supplier<byte[]> body;
  private final String remoteAddress;
  private final Supplier<String> peerCertificate;

  /**
   * Crea la vista.
   *
   * @param method método HTTP
   * @param target {@code path?query} tal como llegó (codificado)
   * @param headers pares {@code [nombre, valor]} en el orden recibido
   * @param body proveedor del cuerpo crudo (se invoca solo si hace falta)
   * @param remoteAddress IP del peer o {@code null}
   */
  public CredentialRequest(
      String method,
      String target,
      List<String[]> headers,
      Supplier<byte[]> body,
      String remoteAddress) {
    this(method, target, headers, body, remoteAddress, null);
  }

  /**
   * Crea la vista con el certificado cliente de la conexión (mTLS).
   *
   * @param method método HTTP
   * @param target {@code path?query} tal como llegó (codificado)
   * @param headers pares {@code [nombre, valor]} en el orden recibido
   * @param body proveedor del cuerpo crudo (se invoca solo si hace falta)
   * @param remoteAddress IP del peer o {@code null}
   * @param peerCertificate proveedor perezoso de {@code b64u(SHA-256(DER))} del certificado cliente
   *     que el contenedor validó, o {@code null} si no hay TLS mutuo
   */
  public CredentialRequest(
      String method,
      String target,
      List<String[]> headers,
      Supplier<byte[]> body,
      String remoteAddress,
      Supplier<String> peerCertificate) {
    this.peerCertificate = peerCertificate;
    this.method = method;
    this.target = target;
    List<String[]> copy = new ArrayList<String[]>();
    for (String[] h : headers) {
      copy.add(new String[] {h[0], h[1]});
    }
    this.headers = Collections.unmodifiableList(copy);
    this.body = body;
    this.remoteAddress = remoteAddress;
  }

  /**
   * Thumbprint del certificado cliente de la conexión.
   *
   * @return {@code b64u(SHA-256(DER))} o {@code null} si no hay certificado
   */
  public String peerCertificateThumbprint() {
    return peerCertificate == null ? null : peerCertificate.get();
  }

  /**
   * Método.
   *
   * @return método HTTP
   */
  public String method() {
    return method;
  }

  /**
   * Target.
   *
   * @return {@code path?query}
   */
  public String target() {
    return target;
  }

  /**
   * Headers.
   *
   * @return lista inmutable de pares
   */
  public List<String[]> headers() {
    return headers;
  }

  /**
   * IP del peer.
   *
   * @return dirección o {@code null}
   */
  public String remoteAddress() {
    return remoteAddress;
  }

  /**
   * Primer valor de un header (sin distinguir mayúsculas).
   *
   * @param name nombre
   * @return valor o {@code null}
   */
  public String header(String name) {
    for (String[] h : headers) {
      if (h[0].equalsIgnoreCase(name)) {
        return h[1];
      }
    }
    return null;
  }

  /**
   * Cantidad de apariciones de un header.
   *
   * @param name nombre
   * @return cuenta
   */
  public int headerCount(String name) {
    int n = 0;
    String lower = name.toLowerCase(Locale.ROOT);
    for (String[] h : headers) {
      if (h[0].toLowerCase(Locale.ROOT).equals(lower)) {
        n++;
      }
    }
    return n;
  }

  /**
   * Cuerpo crudo.
   *
   * @return bytes del cuerpo (vacío si no hay)
   * @throws GuardianException {@code BODY_UNAVAILABLE} si no se pudo leer
   */
  public byte[] body() {
    byte[] b = body.get();
    if (b == null) {
      throw new GuardianException("BODY_UNAVAILABLE");
    }
    return b;
  }
}
