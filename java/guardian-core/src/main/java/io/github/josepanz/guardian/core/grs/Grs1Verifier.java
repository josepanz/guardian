package io.github.josepanz.guardian.core.grs;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.codec.B64u;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Verificación de GRS-1 en el orden normativo (chain lineal): parseo, kid y esquema, skew, firma y,
 * solo entonces, consumo del nonce. Una firma inválida nunca consume el nonce; sin store disponible
 * falla cerrado con {@code STORE_UNAVAILABLE} (el request responde 503).
 */
public final class Grs1Verifier {

  /** Skew de reloj por defecto en segundos. */
  public static final long DEFAULT_SKEW = 300;

  private static final Pattern KID = Pattern.compile("[A-Za-z0-9._~-]{1,64}");
  private static final Pattern TS = Pattern.compile("0|[1-9][0-9]{0,11}");
  private static final Pattern HEADER_NAME = Pattern.compile("[a-z0-9-]+");
  private static final Set<String> PARAMS =
      new HashSet<String>(Arrays.asList("kid", "ts", "nonce", "headers", "sig"));

  private final Map<String, Grs1Key> keys;
  private final long skew;
  private final NonceStore nonces;

  /**
   * Crea el verificador.
   *
   * @param keys claves registradas por kid
   * @param skew tolerancia de reloj en segundos (cero o más)
   * @param nonces store anti-replay
   */
  public Grs1Verifier(Map<String, Grs1Key> keys, long skew, NonceStore nonces) {
    if (skew < 0) {
      throw new GuardianException("INVALID_PARAMS", "skew negativo");
    }
    this.keys = new HashMap<String, Grs1Key>(keys);
    this.skew = skew;
    this.nonces = nonces;
  }

  /** Resultado de una verificación exitosa. */
  public static final class Result {
    private final String kid;
    private final String nonce;

    Result(String kid, String nonce) {
      this.kid = kid;
      this.nonce = nonce;
    }

    /**
     * Kid que firmó.
     *
     * @return kid
     */
    public String kid() {
      return kid;
    }

    /**
     * Nonce consumido.
     *
     * @return nonce en b64u
     */
    public String nonce() {
      return nonce;
    }
  }

  /**
   * Verifica un request.
   *
   * @param request request recibido
   * @param authorization valor del header {@code Authorization}
   * @param now segundos Unix actuales
   * @return kid y nonce del request aceptado
   * @throws GuardianException con el código del primer paso que falla; hacia afuera 401 (503 ante
   *     {@code STORE_UNAVAILABLE})
   */
  public Result verify(Grs1Request request, String authorization, long now) {
    Parsed p = parse(authorization);
    Grs1Key key = keys.get(p.kid);
    if (key == null) {
      throw new GuardianException("UNKNOWN_KID");
    }
    if (key.scheme() != p.scheme) {
      throw new GuardianException("ALG_MISMATCH");
    }
    if (Math.abs(now - p.ts) > skew) {
      throw new GuardianException("TS_OUT_OF_SKEW");
    }
    String canonical = Grs1.canonicalRequest(request, p.headers, p.tsText, p.nonce);
    if (!key.verify(canonical.getBytes(StandardCharsets.UTF_8), p.signature)) {
      throw new GuardianException("INVALID_SIGNATURE");
    }
    boolean fresh;
    try {
      fresh = nonces.putIfAbsent(p.kid + ":" + p.nonce, 2 * skew);
    } catch (RuntimeException e) {
      throw new GuardianException("STORE_UNAVAILABLE");
    }
    if (!fresh) {
      throw new GuardianException("REPLAYED_NONCE");
    }
    return new Result(p.kid, p.nonce);
  }

  /** Campos de un header {@code Authorization: GRS1-*} ya parseado. */
  public static final class Parsed {
    private Grs1Scheme scheme;
    private String kid;
    private long ts;
    private String tsText;
    private String nonce;
    private List<String> headers;
    private byte[] signature;

    /**
     * Esquema.
     *
     * @return esquema de firma
     */
    public Grs1Scheme scheme() {
      return scheme;
    }

    /**
     * Kid.
     *
     * @return kid
     */
    public String kid() {
      return kid;
    }

    /**
     * Timestamp.
     *
     * @return segundos Unix en decimal
     */
    public String ts() {
      return tsText;
    }

    /**
     * Nonce.
     *
     * @return b64u de 16 bytes
     */
    public String nonce() {
      return nonce;
    }

    /**
     * Nombres de headers firmados.
     *
     * @return lista en el orden declarado
     */
    public List<String> headerNames() {
      return java.util.Collections.unmodifiableList(headers);
    }

    /**
     * Firma.
     *
     * @return copia de los bytes
     */
    public byte[] signature() {
      return signature.clone();
    }
  }

  /**
   * Parsea un header {@code Authorization: GRS1-*} con las mismas reglas que {@link #verify}.
   *
   * @param header valor completo del header
   * @return campos parseados
   * @throws GuardianException {@code UNSUPPORTED_SCHEME}, {@code BAD_AUTHORIZATION}, {@code
   *     BAD_TS}, {@code BAD_NONCE}, {@code BAD_SIGNED_HEADERS} o {@code BAD_SIGNATURE_FORMAT}
   */
  public static Parsed parseAuthorization(String header) {
    return parse(header);
  }

  /**
   * Verifica los insumos de GRS-1 que llegan ya armados (CREDENTIAL-VERIFY §4, pasos 1 a 4): kid,
   * esquema, skew y firma sobre el canonical. NO consume el nonce.
   *
   * @param scheme nombre del esquema
   * @param kid kid
   * @param canonical request canónico
   * @param signature firma en b64u
   * @param keys resolución de claves por kid ({@code null} si no existe)
   * @param now segundos Unix actuales
   * @param skew tolerancia de reloj en segundos
   * @return kid y nonce
   * @throws GuardianException con el código del primer paso que falla
   */
  public static Result verifyCanonical(
      String scheme,
      String kid,
      String canonical,
      String signature,
      Map<String, Grs1Key> keys,
      long now,
      long skew) {
    Grs1.CanonicalParts parts = Grs1.parseCanonical(canonical);
    if (!KID.matcher(kid).matches()) {
      throw new GuardianException("BAD_AUTHORIZATION");
    }
    Grs1Scheme sch = Grs1Scheme.parse(scheme);
    byte[] sig;
    try {
      sig = B64u.decode(signature);
    } catch (GuardianException e) {
      throw new GuardianException("BAD_SIGNATURE_FORMAT");
    }
    if (sig.length != sch.signatureLength()) {
      throw new GuardianException("BAD_SIGNATURE_FORMAT");
    }
    Grs1Key key = keys.get(kid);
    if (key == null) {
      throw new GuardianException("UNKNOWN_KID");
    }
    if (key.scheme() != sch) {
      throw new GuardianException("ALG_MISMATCH");
    }
    if (Math.abs(now - Long.parseLong(parts.ts())) > skew) {
      throw new GuardianException("TS_OUT_OF_SKEW");
    }
    if (!key.verify(canonical.getBytes(StandardCharsets.UTF_8), sig)) {
      throw new GuardianException("INVALID_SIGNATURE");
    }
    return new Result(kid, parts.nonce());
  }

  private static Parsed parse(String header) {
    int sp = header.indexOf(' ');
    if (sp < 0) {
      throw new GuardianException("UNSUPPORTED_SCHEME");
    }
    Parsed p = new Parsed();
    p.scheme = Grs1Scheme.parse(header.substring(0, sp));
    Map<String, String> params = new HashMap<String, String>();
    for (String part : header.substring(sp + 1).split(",", -1)) {
      int eq = part.indexOf('=');
      if (eq < 0) {
        throw new GuardianException("BAD_AUTHORIZATION");
      }
      String k = part.substring(0, eq);
      if (params.containsKey(k) || !PARAMS.contains(k)) {
        throw new GuardianException("BAD_AUTHORIZATION");
      }
      params.put(k, part.substring(eq + 1));
    }
    if (params.size() != PARAMS.size()) {
      throw new GuardianException("BAD_AUTHORIZATION");
    }
    p.kid = params.get("kid");
    if (!KID.matcher(p.kid).matches()) {
      throw new GuardianException("BAD_AUTHORIZATION");
    }
    p.tsText = params.get("ts");
    if (!TS.matcher(p.tsText).matches()) {
      throw new GuardianException("BAD_TS");
    }
    p.ts = Long.parseLong(p.tsText);
    p.nonce = params.get("nonce");
    Grs1.checkNonce(p.nonce);
    List<String> names = new ArrayList<String>(Arrays.asList(params.get("headers").split(";", -1)));
    Set<String> unique = new HashSet<String>(names);
    for (String n : names) {
      if (!HEADER_NAME.matcher(n).matches()) {
        throw new GuardianException("BAD_SIGNED_HEADERS");
      }
    }
    if (unique.size() != names.size() || !unique.contains("host")) {
      throw new GuardianException("BAD_SIGNED_HEADERS");
    }
    p.headers = names;
    try {
      p.signature = B64u.decode(params.get("sig"));
    } catch (GuardianException e) {
      throw new GuardianException("BAD_SIGNATURE_FORMAT");
    }
    if (p.signature.length != p.scheme.signatureLength()) {
      throw new GuardianException("BAD_SIGNATURE_FORMAT");
    }
    return p;
  }
}
