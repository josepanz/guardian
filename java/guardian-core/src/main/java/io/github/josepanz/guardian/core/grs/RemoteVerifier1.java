package io.github.josepanz.guardian.core.grs;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.codec.Lp;
import io.github.josepanz.guardian.core.crypto.Bytes;
import io.github.josepanz.guardian.core.crypto.Hkdf;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * REMOTE-VERIFIER (spec/REMOTE-VERIFIER.md): ida y vuelta firmadas con GRS-1 entre guardian y el
 * verificador de un integrador. Patrón: facade sobre {@link Grs1} y {@link Grs1Verifier}: fija
 * kids, headers firmados y claves por dirección para que el integrador no reimplemente nada.
 */
public final class RemoteVerifier1 {

  /** kid del pedido (guardian hacia el verificador). */
  public static final String REQUEST_KID = "gdn";

  /** kid de la respuesta (verificador hacia guardian). */
  public static final String RESPONSE_KID = "rv";

  /** Header que liga la respuesta al pedido: lleva el nonce GRS-1 del pedido. */
  public static final String NONCE_HEADER = "x-gdn-request-nonce";

  private static final String JSON = "application/json";
  private static final int MIN_SHARED_BYTES = 32;
  private static final long DEFAULT_SKEW = Grs1Verifier.DEFAULT_SKEW;

  private RemoteVerifier1() {}

  /** Identidad del pedido: método, request-target ({@code /ruta?query}) y host. */
  public static final class Call {
    private final String method;
    private final String target;
    private final String host;

    /**
     * Crea la identidad del pedido.
     *
     * @param method método HTTP
     * @param target request-target
     * @param host valor del header {@code host}
     */
    public Call(String method, String target, String host) {
      this.method = method;
      this.target = target;
      this.host = host;
    }

    String method() {
      return method;
    }

    String target() {
      return target;
    }

    String host() {
      return host;
    }
  }

  /**
   * Clave de una dirección: {@code HKDF-Expand(shared, "rv1" || LP(direction), 32)}.
   *
   * @param shared secreto compartido de 32 bytes o más
   * @param direction {@code request} o {@code response}
   * @return clave de 32 bytes
   */
  public static byte[] key(byte[] shared, String direction) {
    if (shared.length < MIN_SHARED_BYTES) {
      throw new GuardianException("BAD_SHARED_SECRET");
    }
    if (!"request".equals(direction) && !"response".equals(direction)) {
      throw new GuardianException("BAD_DIRECTION");
    }
    return Hkdf.expand(shared, Lp.builder().raw("rv1").lp(direction).build(), 32);
  }

  private static Grs1Request request(Call call, String contentType, byte[] body, String echoed) {
    List<String[]> headers = new ArrayList<String[]>();
    headers.add(new String[] {"host", call.host()});
    headers.add(new String[] {"content-type", contentType});
    if (echoed != null) {
      headers.add(new String[] {NONCE_HEADER, echoed});
    }
    return new Grs1Request(call.method(), call.target(), headers, body);
  }

  /**
   * Firma el pedido de guardian al verificador (kid {@code gdn}, headers {@code
   * host;content-type}).
   *
   * @param shared secreto compartido
   * @param call método, target y host
   * @param body cuerpo JSON exacto
   * @param ts segundos Unix
   * @return header y datos de la firma
   */
  public static Grs1.Signed signRequest(byte[] shared, Call call, byte[] body, long ts) {
    byte[] nonce = new byte[16];
    new java.security.SecureRandom().nextBytes(nonce);
    return signRequest(shared, call, body, Long.toString(ts), nonce);
  }

  /** Variante con nonce inyectado: solo para vectores de prueba. */
  static Grs1.Signed signRequest(byte[] shared, Call call, byte[] body, String ts, byte[] nonce) {
    byte[] k = key(shared, "request");
    try {
      return Grs1.sign(
          Grs1Key.hmac(k),
          REQUEST_KID,
          ts,
          nonce,
          request(call, JSON, body, null),
          Arrays.asList("host", "content-type"));
    } finally {
      Bytes.wipe(k);
    }
  }

  /**
   * Lado del integrador: verifica firma y skew del pedido. El nonce se consume en {@code nonces};
   * el integrador pasa su propio store para rechazar repeticiones.
   *
   * @param shared secreto compartido
   * @param call método, target y host del pedido recibido
   * @param contentType valor recibido de {@code content-type}
   * @param body cuerpo recibido
   * @param authorization header {@code Authorization} recibido
   * @param now segundos Unix
   * @param skew skew en segundos
   * @param nonces store de nonces
   * @return kid y nonce verificados
   */
  public static Grs1Verifier.Result verifyRequest(
      byte[] shared,
      Call call,
      String contentType,
      byte[] body,
      String authorization,
      long now,
      long skew,
      NonceStore nonces) {
    byte[] k = key(shared, "request");
    try {
      Map<String, Grs1Key> keys = new HashMap<String, Grs1Key>();
      keys.put(REQUEST_KID, Grs1Key.hmac(k));
      return new Grs1Verifier(keys, skew, nonces)
          .verify(request(call, contentType, body, null), authorization, now);
    } finally {
      Bytes.wipe(k);
    }
  }

  /**
   * Lado del integrador: firma la respuesta {@code {subject, claims}} ligada al nonce del pedido
   * (kid {@code rv}).
   *
   * @param shared secreto compartido
   * @param call el mismo método, target y host del pedido que se responde
   * @param contentType content-type de la respuesta
   * @param body cuerpo de la respuesta
   * @param requestNonce nonce GRS-1 del pedido
   * @param ts segundos Unix
   * @return header de firma; {@code requestNonce} va en {@link #NONCE_HEADER}
   */
  public static Grs1.Signed signResponse(
      byte[] shared, Call call, String contentType, byte[] body, String requestNonce, long ts) {
    byte[] nonce = new byte[16];
    new java.security.SecureRandom().nextBytes(nonce);
    return signResponse(shared, call, contentType, body, requestNonce, Long.toString(ts), nonce);
  }

  /** Variante con nonce inyectado: solo para vectores de prueba. */
  static Grs1.Signed signResponse(
      byte[] shared,
      Call call,
      String contentType,
      byte[] body,
      String requestNonce,
      String ts,
      byte[] nonce) {
    byte[] k = key(shared, "response");
    try {
      return Grs1.sign(
          Grs1Key.hmac(k),
          RESPONSE_KID,
          ts,
          nonce,
          request(call, contentType, body, requestNonce),
          Arrays.asList("host", "content-type", NONCE_HEADER));
    } finally {
      Bytes.wipe(k);
    }
  }

  /**
   * Lado de guardian: la respuesta solo vale con firma, eco del nonce del pedido y firma de vuelta
   * (kid {@code rv}) válida y dentro de la skew.
   *
   * @param shared secreto compartido
   * @param call método, target y host del pedido enviado
   * @param requestNonce nonce GRS-1 del pedido enviado
   * @param authorization {@code Authorization} de la respuesta (puede ser {@code null})
   * @param echoedNonce {@link #NONCE_HEADER} de la respuesta (puede ser {@code null})
   * @param contentType content-type de la respuesta
   * @param body cuerpo de la respuesta
   * @param now segundos Unix
   * @param skew skew en segundos
   * @return kid y nonce de la firma de respuesta
   * @throws GuardianException {@code MISSING_RESPONSE_SIGNATURE}, {@code NONCE_MISMATCH} o un error
   *     de GRS-1
   */
  public static Grs1Verifier.Result verifyResponse(
      byte[] shared,
      Call call,
      String requestNonce,
      String authorization,
      String echoedNonce,
      String contentType,
      byte[] body,
      long now,
      long skew) {
    if (authorization == null
        || authorization.isEmpty()
        || echoedNonce == null
        || echoedNonce.isEmpty()) {
      throw new GuardianException("MISSING_RESPONSE_SIGNATURE");
    }
    if (!Bytes.constantTimeEquals(
        echoedNonce.getBytes(StandardCharsets.UTF_8),
        requestNonce.getBytes(StandardCharsets.UTF_8))) {
      throw new GuardianException("NONCE_MISMATCH");
    }
    byte[] k = key(shared, "response");
    try {
      Map<String, Grs1Key> keys = new HashMap<String, Grs1Key>();
      keys.put(RESPONSE_KID, Grs1Key.hmac(k));
      return new Grs1Verifier(keys, skew, new MemoryNonceStore())
          .verify(request(call, contentType, body, echoedNonce), authorization, now);
    } finally {
      Bytes.wipe(k);
    }
  }

  /**
   * Skew por defecto (300 s).
   *
   * @return segundos
   */
  public static long defaultSkew() {
    return DEFAULT_SKEW;
  }
}
