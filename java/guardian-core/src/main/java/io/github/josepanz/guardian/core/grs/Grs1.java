package io.github.josepanz.guardian.core.grs;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.codec.B62;
import io.github.josepanz.guardian.core.codec.B64u;
import io.github.josepanz.guardian.core.codec.Hex;
import io.github.josepanz.guardian.core.codec.Lp;
import io.github.josepanz.guardian.core.crypto.Bytes;
import io.github.josepanz.guardian.core.crypto.Hkdf;
import io.github.josepanz.guardian.core.crypto.Hmac;
import io.github.josepanz.guardian.core.gkd.Keyring;
import io.github.josepanz.guardian.core.gkd.Purpose;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * GRS-1: request canónico y firma. Funciones puras (utility); la verificación con anti-replay vive
 * en {@link Grs1Verifier}. El nonce sale de {@code SecureRandom}; la variante con nonce inyectado
 * es solo para vectores.
 */
public final class Grs1 {

  private static final Pattern METHOD = Pattern.compile("[A-Z]+");
  private static final Pattern TS = Pattern.compile("0|[1-9][0-9]{0,11}");
  private static final Pattern HEADER_NAME = Pattern.compile("[a-z0-9-]+");
  private static final Pattern BODY_HASH = Pattern.compile("[0-9a-f]{64}");
  private static final SecureRandom RANDOM = new SecureRandom();

  private Grs1() {}

  /** Request firmado: header listo, canonical y firma. */
  public static final class Signed {
    private final String authorization;
    private final String canonical;
    private final byte[] signature;
    private final String nonce;

    Signed(String authorization, String canonical, byte[] signature, String nonce) {
      this.authorization = authorization;
      this.canonical = canonical;
      this.signature = signature;
      this.nonce = nonce;
    }

    /**
     * Valor del header {@code Authorization}.
     *
     * @return header completo
     */
    public String authorization() {
      return authorization;
    }

    /**
     * Canonical que se firmó.
     *
     * @return canonical
     */
    public String canonical() {
      return canonical;
    }

    /**
     * Firma cruda.
     *
     * @return copia de la firma
     */
    public byte[] signature() {
      return signature.clone();
    }

    /**
     * Nonce en b64u.
     *
     * @return nonce
     */
    public String nonce() {
      return nonce;
    }
  }

  /**
   * Firma un request con un nonce aleatorio.
   *
   * @param key clave de firma (HMAC o privada)
   * @param kid identificador de la clave
   * @param ts segundos Unix
   * @param request request a firmar
   * @param signedHeaders nombres de headers a firmar (en minúscula, incluye {@code host})
   * @return header y datos de la firma
   */
  public static Signed sign(
      Grs1Key key, String kid, long ts, Grs1Request request, List<String> signedHeaders) {
    byte[] nonce = new byte[16];
    RANDOM.nextBytes(nonce);
    return sign(key, kid, Long.toString(ts), nonce, request, signedHeaders);
  }

  /** Variante con nonce inyectado: solo para vectores de prueba. */
  static Signed sign(
      Grs1Key key,
      String kid,
      String ts,
      byte[] nonce,
      Grs1Request request,
      List<String> signedHeaders) {
    if (!kid.matches("[A-Za-z0-9._~-]{1,64}")) {
      throw new GuardianException("BAD_AUTHORIZATION", "kid inválido");
    }
    String nonceText = B64u.encode(nonce);
    String canonical = canonicalRequest(request, signedHeaders, ts, nonceText);
    byte[] sig = key.sign(canonical.getBytes(StandardCharsets.UTF_8));
    String header =
        key.scheme().wire()
            + " kid="
            + kid
            + ",ts="
            + ts
            + ",nonce="
            + nonceText
            + ",headers="
            + join(signedHeaders, ";")
            + ",sig="
            + B64u.encode(sig);
    return new Signed(header, canonical, sig, nonceText);
  }

  /**
   * Request canónico de GRS-1 §2.
   *
   * @param request request
   * @param signedHeaders nombres de headers firmados, en el orden declarado
   * @param ts segundos Unix en decimal sin ceros a la izquierda
   * @param nonce b64u de 16 bytes
   * @return canonical separado por LF
   */
  public static String canonicalRequest(
      Grs1Request request, List<String> signedHeaders, String ts, String nonce) {
    String method = request.method().toUpperCase(Locale.ROOT);
    if (!METHOD.matcher(method).matches()) {
      throw new GuardianException("BAD_METHOD");
    }
    String headers = signedHeaderLines(request, signedHeaders);
    String target = request.target();
    int q = target.indexOf('?');
    String path = canonicalPath(q < 0 ? target : target.substring(0, q));
    String query = canonicalQuery(q < 0 ? "" : target.substring(q + 1));
    if (!TS.matcher(ts).matches()) {
      throw new GuardianException("BAD_TS");
    }
    checkNonce(nonce);
    return "GRS1\n"
        + method
        + "\n"
        + path
        + "\n"
        + query
        + "\n"
        + headers
        + "\n"
        + ts
        + "\n"
        + nonce
        + "\n"
        + Hex.encode(Hmac.digest(request.body()));
  }

  /**
   * Ruta canónica (GRS-1 §2.1).
   *
   * @param path ruta que empieza con {@code /}
   * @return ruta con percent-encoding normalizado
   */
  public static String canonicalPath(String path) {
    if (!path.startsWith("/") || path.indexOf('#') >= 0 || hasControl(path)) {
      throw new GuardianException("BAD_PATH");
    }
    String[] segments = path.split("/", -1);
    StringBuilder sb = new StringBuilder();
    for (int i = 0; i < segments.length; i++) {
      if (i > 0) {
        sb.append('/');
      }
      sb.append(normalize(segments[i]));
    }
    return sb.toString();
  }

  /**
   * Query canónica (GRS-1 §2.2): pares ordenados de forma estable por nombre (los valores repetidos
   * conservan su orden); {@code +} no es espacio.
   *
   * @param query query sin el {@code ?}
   * @return query canónica
   */
  public static String canonicalQuery(String query) {
    if (hasControl(query) || query.indexOf('#') >= 0) {
      throw new GuardianException("BAD_QUERY");
    }
    if (query.isEmpty()) {
      return "";
    }
    List<String[]> pairs = new ArrayList<String[]>();
    for (String pair : query.split("&", -1)) {
      if (pair.isEmpty()) {
        continue;
      }
      int eq = pair.indexOf('=');
      String name = eq < 0 ? pair : pair.substring(0, eq);
      String value = eq < 0 ? "" : pair.substring(eq + 1);
      pairs.add(new String[] {normalize(name), normalize(value)});
    }
    Collections.sort(
        pairs,
        new Comparator<String[]>() {
          @Override
          public int compare(String[] a, String[] b) {
            // Orden estable por nombre: los valores repetidos conservan su orden de aparición.
            return a[0].compareTo(b[0]);
          }
        });
    StringBuilder sb = new StringBuilder();
    for (String[] p : pairs) {
      if (sb.length() > 0) {
        sb.append('&');
      }
      sb.append(p[0]).append('=').append(p[1]);
    }
    return sb.toString();
  }

  /**
   * Clave HMAC de un webhook: {@code SK("webhook", v, ["tenant:<t>", "endpoint:<e>"])}.
   *
   * @param keyring master keys; la versión debe estar {@code active}
   * @param version versión
   * @param tenant tenant
   * @param endpoint id del endpoint
   * @return clave de 32 bytes
   */
  public static byte[] webhookKey(Keyring keyring, long version, String tenant, String endpoint) {
    return keyring.deriveForIssue(
        Purpose.WEBHOOK, version, "tenant:" + tenant, "endpoint:" + endpoint);
  }

  /**
   * Clave HMAC desde el secreto de una credencial GAK-1: {@code HKDF-Expand(M, "grs1" ||
   * LP("apikey-hmac"), 32)} con {@code M} el entero b62 del secreto como 32 bytes big-endian.
   * Firmar nunca expone el secreto.
   *
   * @param secret secreto b62 de 43 caracteres
   * @return clave de 32 bytes
   */
  public static byte[] apiKeyHmacKey(char[] secret) {
    BigInteger v = B62.decode(CharBuffer.wrap(secret));
    byte[] raw = v.toByteArray();
    byte[] m = new byte[32];
    int len = Math.min(raw.length, 32);
    System.arraycopy(raw, raw.length - len, m, 32 - len, len);
    if (v.bitLength() > 256) {
      throw new GuardianException("BAD_FORMAT");
    }
    Bytes.wipe(raw);
    try {
      return Hkdf.expand(m, Lp.builder().raw("grs1").lp("apikey-hmac").build(), 32);
    } finally {
      Bytes.wipe(m);
    }
  }

  /**
   * Canonical de las líneas de headers firmados (GRS-1 §2.3).
   *
   * @param request request
   * @param signedHeaders nombres en el orden declarado
   * @return líneas {@code nombre:valor} unidas por LF
   */
  static String signedHeaderLines(Grs1Request request, List<String> signedHeaders) {
    if (!signedHeaders.contains("host")) {
      throw new GuardianException("HOST_NOT_SIGNED");
    }
    List<String> seen = new ArrayList<String>();
    for (String name : signedHeaders) {
      if (!HEADER_NAME.matcher(name).matches() || seen.contains(name)) {
        throw new GuardianException("BAD_SIGNED_HEADERS");
      }
      seen.add(name);
    }
    List<String> lines = new ArrayList<String>();
    for (String name : signedHeaders) {
      String value = null;
      int count = 0;
      for (String[] h : request.headers()) {
        if (h[0].equalsIgnoreCase(name)) {
          count++;
          value = h[1];
        }
      }
      if (count == 0) {
        throw new GuardianException("MISSING_SIGNED_HEADER");
      }
      if (count > 1) {
        throw new GuardianException("DUPLICATE_SIGNED_HEADER");
      }
      String trimmed = trimHttp(value);
      if (hasControl(trimmed)) {
        throw new GuardianException("BAD_HEADER_VALUE");
      }
      lines.add(name + ":" + trimmed);
    }
    return join(lines, "\n");
  }

  /** Partes de un canonical ya partido (CREDENTIAL-VERIFY §3.2). Inmutable. */
  public static final class CanonicalParts {
    private final String method;
    private final String ts;
    private final String nonce;
    private final List<String> signedHeaders;

    CanonicalParts(String method, String ts, String nonce, List<String> signedHeaders) {
      this.method = method;
      this.ts = ts;
      this.nonce = nonce;
      this.signedHeaders = Collections.unmodifiableList(new ArrayList<String>(signedHeaders));
    }

    /**
     * Método HTTP.
     *
     * @return método en mayúsculas
     */
    public String method() {
      return method;
    }

    /**
     * Timestamp.
     *
     * @return segundos Unix en decimal
     */
    public String ts() {
      return ts;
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
     * Nombres de los headers firmados, en orden.
     *
     * @return lista inmutable
     */
    public List<String> signedHeaders() {
      return signedHeaders;
    }
  }

  /**
   * Parte un canonical de GRS-1 (CREDENTIAL-VERIFY §3.2) sin reconstruirlo.
   *
   * @param canonical request canónico completo
   * @return método, ts, nonce y nombres de headers firmados
   * @throws GuardianException {@code BAD_CANONICAL} si no tiene la forma de §3.2
   */
  public static CanonicalParts parseCanonical(String canonical) {
    String[] parts = canonical.split("\n", -1);
    if (parts.length < 8
        || !"GRS1".equals(parts[0])
        || !METHOD.matcher(parts[1]).matches()
        || !parts[2].startsWith("/")) {
      throw new GuardianException("BAD_CANONICAL");
    }
    List<String> names = new ArrayList<String>();
    for (int i = 4; i < parts.length - 3; i++) {
      int colon = parts[i].indexOf(':');
      String name = colon < 0 ? "" : parts[i].substring(0, colon);
      if (!HEADER_NAME.matcher(name).matches()) {
        throw new GuardianException("BAD_CANONICAL");
      }
      names.add(name);
    }
    String ts = parts[parts.length - 3];
    String nonce = parts[parts.length - 2];
    String bodyHash = parts[parts.length - 1];
    if (!names.contains("host")
        || !TS.matcher(ts).matches()
        || !BODY_HASH.matcher(bodyHash).matches()) {
      throw new GuardianException("BAD_CANONICAL");
    }
    try {
      B64u.decodeExact(nonce, 16, "BAD_CANONICAL");
    } catch (GuardianException e) {
      throw new GuardianException("BAD_CANONICAL");
    }
    return new CanonicalParts(parts[1], ts, nonce, names);
  }

  static void checkNonce(String nonce) {
    try {
      B64u.decodeExact(nonce, 16, "BAD_NONCE");
    } catch (GuardianException e) {
      throw new GuardianException("BAD_NONCE");
    }
  }

  private static String trimHttp(String s) {
    int a = 0;
    int b = s.length();
    while (a < b && (s.charAt(a) == ' ' || s.charAt(a) == '\t')) {
      a++;
    }
    while (b > a && (s.charAt(b - 1) == ' ' || s.charAt(b - 1) == '\t')) {
      b--;
    }
    return s.substring(a, b);
  }

  private static boolean hasControl(String s) {
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      if (c < 0x20 || c == 0x7F) {
        return true;
      }
    }
    return false;
  }

  /**
   * Decodifica el percent-encoding a bytes UTF-8 y lo vuelve a codificar con hex en mayúscula (RFC
   * 3986).
   */
  private static String normalize(String component) {
    ByteArrayOutputStream raw = new ByteArrayOutputStream();
    for (int i = 0; i < component.length(); ) {
      int cp = component.codePointAt(i);
      if (cp == '%') {
        if (i + 3 > component.length()) {
          throw new GuardianException("BAD_PERCENT_ENCODING");
        }
        int hi = Character.digit(component.charAt(i + 1), 16);
        int lo = Character.digit(component.charAt(i + 2), 16);
        if (hi < 0 || lo < 0 || component.charAt(i + 1) > 127 || component.charAt(i + 2) > 127) {
          throw new GuardianException("BAD_PERCENT_ENCODING");
        }
        raw.write((hi << 4) | lo);
        i += 3;
      } else {
        byte[] b = new String(Character.toChars(cp)).getBytes(StandardCharsets.UTF_8);
        raw.write(b, 0, b.length);
        i += Character.charCount(cp);
      }
    }
    StringBuilder sb = new StringBuilder();
    for (byte b : raw.toByteArray()) {
      int c = b & 0xFF;
      boolean unreserved =
          (c >= 'A' && c <= 'Z')
              || (c >= 'a' && c <= 'z')
              || (c >= '0' && c <= '9')
              || c == '-'
              || c == '.'
              || c == '_'
              || c == '~';
      if (unreserved) {
        sb.append((char) c);
      } else {
        sb.append('%').append(Character.toUpperCase(Character.forDigit(c >> 4, 16)));
        sb.append(Character.toUpperCase(Character.forDigit(c & 0xF, 16)));
      }
    }
    return sb.toString();
  }

  private static String join(List<String> parts, String sep) {
    StringBuilder sb = new StringBuilder();
    for (int i = 0; i < parts.size(); i++) {
      if (i > 0) {
        sb.append(sep);
      }
      sb.append(parts.get(i));
    }
    return sb.toString();
  }
}
