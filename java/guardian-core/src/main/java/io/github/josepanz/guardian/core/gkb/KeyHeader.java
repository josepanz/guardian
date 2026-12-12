package io.github.josepanz.guardian.core.gkb;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.codec.Lp;
import io.github.josepanz.guardian.core.gkd.Gkd1;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.time.format.ResolverStyle;
import java.util.regex.Pattern;

/**
 * Header autenticado de un key block GKB-1. Inmutable y siempre válido: el constructor aplica las
 * reglas de la spec (listas cerradas, consistencia entre usage y mode, kid, notAfter).
 */
public final class KeyHeader {

  private static final DateTimeFormatter NOT_AFTER =
      DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss'Z'")
          .withResolverStyle(ResolverStyle.STRICT);
  private static final Pattern NOT_AFTER_SHAPE =
      Pattern.compile("[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z");
  private static final Pattern VERSION = Pattern.compile("[1-9][0-9]{0,9}");

  private final KeyAlgorithm algorithm;
  private final KeyUsage usage;
  private final KeyMode mode;
  private final Exportability exportability;
  private final long version;
  private final String kid;
  private final String notAfter;

  /**
   * Crea el header. Valida versión, kid, notAfter y consistencia.
   *
   * @param algorithm algoritmo
   * @param usage uso
   * @param mode modo
   * @param exportability política de exportación
   * @param version versión de la master key (1 a 2^32 - 1)
   * @param kid identificador de la clave (no vacío, sin control, hasta 128 bytes)
   * @param notAfter vacío o {@code YYYY-MM-DDTHH:MM:SSZ} en UTC
   */
  public KeyHeader(
      KeyAlgorithm algorithm,
      KeyUsage usage,
      KeyMode mode,
      Exportability exportability,
      long version,
      String kid,
      String notAfter) {
    if (version < 1 || version > Gkd1.MAX_VERSION) {
      throw new GuardianException("INVALID_VERSION");
    }
    if (kid.isEmpty()
        || Gkd1.hasControl(kid)
        || kid.getBytes(StandardCharsets.UTF_8).length > 128) {
      throw new GuardianException("INVALID_KID");
    }
    if (!notAfter.isEmpty()) {
      parseNotAfter(notAfter);
    }
    if ((usage.isGenerator() && mode == KeyMode.VERIFY_ONLY)
        || (usage.isVerifier() && mode == KeyMode.GENERATE_ONLY)) {
      throw new GuardianException("INCONSISTENT_ATTRIBUTES");
    }
    this.algorithm = algorithm;
    this.usage = usage;
    this.mode = mode;
    this.exportability = exportability;
    this.version = version;
    this.kid = kid;
    this.notAfter = notAfter;
  }

  /**
   * Crea el header desde los nombres de la spec, validando en el orden alg, usage, mode,
   * exportability, versión, kid, notAfter y consistencia.
   *
   * @param alg algoritmo
   * @param usage uso
   * @param mode modo
   * @param exportability política de exportación
   * @param version versión
   * @param kid identificador
   * @param notAfter vacío o fecha UTC
   * @return header válido
   */
  public static KeyHeader parse(
      String alg,
      String usage,
      String mode,
      String exportability,
      long version,
      String kid,
      String notAfter) {
    return new KeyHeader(
        KeyAlgorithm.parse(alg),
        KeyUsage.parse(usage),
        KeyMode.parse(mode),
        Exportability.parse(exportability),
        version,
        kid,
        notAfter);
  }

  /**
   * Bytes normativos del header (también el AAD del bloque).
   *
   * @return {@code "GKB1" || LP(alg) || ... || LP(notAfter)}
   */
  public byte[] encode() {
    return Lp.builder()
        .raw("GKB1")
        .lp(algorithm.wire())
        .lp(usage.wire())
        .lp(mode.wire())
        .lp(exportability.wire())
        .lp(Long.toString(version))
        .lp(kid)
        .lp(notAfter)
        .build();
  }

  /**
   * Decodifica un header sin bytes sobrantes ni longitudes fuera del buffer.
   *
   * @param bytes header recibido
   * @return header válido
   * @throws GuardianException {@code BAD_HEADER} si está mal formado, o el código del atributo
   *     inválido
   */
  public static KeyHeader decode(byte[] bytes) {
    if (bytes.length < 4 || !"GKB1".equals(new String(bytes, 0, 4, StandardCharsets.US_ASCII))) {
      throw new GuardianException("BAD_HEADER");
    }
    ByteBuffer buf = ByteBuffer.wrap(bytes, 4, bytes.length - 4);
    String[] f = new String[7];
    for (int i = 0; i < f.length; i++) {
      if (buf.remaining() < 2) {
        throw new GuardianException("BAD_HEADER");
      }
      int len = buf.getShort() & 0xFFFF;
      if (buf.remaining() < len) {
        throw new GuardianException("BAD_HEADER");
      }
      byte[] raw = new byte[len];
      buf.get(raw);
      f[i] = strictUtf8(raw);
    }
    if (buf.hasRemaining()) {
      throw new GuardianException("BAD_HEADER");
    }
    if (!VERSION.matcher(f[4]).matches()) {
      throw new GuardianException("INVALID_VERSION");
    }
    return parse(f[0], f[1], f[2], f[3], Long.parseLong(f[4]), f[5], f[6]);
  }

  private static String strictUtf8(byte[] raw) {
    try {
      return StandardCharsets.UTF_8
          .newDecoder()
          .onMalformedInput(CodingErrorAction.REPORT)
          .onUnmappableCharacter(CodingErrorAction.REPORT)
          .decode(ByteBuffer.wrap(raw))
          .toString();
    } catch (CharacterCodingException e) {
      throw new GuardianException("BAD_HEADER");
    }
  }

  private static long parseNotAfter(String text) {
    if (!NOT_AFTER_SHAPE.matcher(text).matches()) {
      throw new GuardianException("INVALID_NOT_AFTER");
    }
    try {
      return LocalDateTime.parse(text, NOT_AFTER).toEpochSecond(ZoneOffset.UTC);
    } catch (DateTimeParseException e) {
      throw new GuardianException("INVALID_NOT_AFTER");
    }
  }

  /**
   * Vencimiento en segundos Unix.
   *
   * @return segundos Unix o {@code null} si no vence
   */
  public Long notAfterEpoch() {
    return notAfter.isEmpty() ? null : Long.valueOf(parseNotAfter(notAfter));
  }

  /**
   * Algoritmo.
   *
   * @return algoritmo
   */
  public KeyAlgorithm algorithm() {
    return algorithm;
  }

  /**
   * Uso.
   *
   * @return uso
   */
  public KeyUsage usage() {
    return usage;
  }

  /**
   * Modo.
   *
   * @return modo
   */
  public KeyMode mode() {
    return mode;
  }

  /**
   * Política de exportación.
   *
   * @return política
   */
  public Exportability exportability() {
    return exportability;
  }

  /**
   * Versión de master key.
   *
   * @return versión
   */
  public long version() {
    return version;
  }

  /**
   * Identificador de la clave.
   *
   * @return kid
   */
  public String kid() {
    return kid;
  }

  /**
   * Vencimiento textual.
   *
   * @return vacío o {@code YYYY-MM-DDTHH:MM:SSZ}
   */
  public String notAfter() {
    return notAfter;
  }

  @Override
  public String toString() {
    return "KeyHeader[alg="
        + algorithm.wire()
        + ", usage="
        + usage.wire()
        + ", mode="
        + mode.wire()
        + ", exportability="
        + exportability.wire()
        + ", v="
        + version
        + ", kid="
        + kid
        + ", notAfter="
        + notAfter
        + "]";
  }
}
