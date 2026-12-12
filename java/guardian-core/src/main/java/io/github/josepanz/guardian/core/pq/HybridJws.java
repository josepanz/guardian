package io.github.josepanz.guardian.core.pq;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.codec.B64u;
import io.github.josepanz.guardian.core.crypto.EcdsaP256;
import io.github.josepanz.guardian.core.json.Json;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * JWS híbrido y post-cuántico (spec/PQ-PROFILES §3-§6). Patrón: verificador guiado por perfil: la
 * política (no el emisor del token) fija el conjunto de firmas exigido; el {@code alg} sale de la
 * clave registrada y el del header solo se compara. Firmas: ES256 (JOSE) y ML-DSA-65 (contexto
 * vacío).
 */
public final class HybridJws {

  private static final Pattern PQS_TAIL =
      Pattern.compile("^(.*),\"pqs\":\"([A-Za-z0-9_-]+)\"\\}\\z", Pattern.DOTALL);

  private HybridJws() {}

  /** Firmante ES256. */
  public static final class EsSigner {
    private final String kid;
    private final PrivateKey key;

    private EsSigner(String kid, PrivateKey key) {
      this.kid = kid;
      this.key = key;
    }

    /**
     * Crea un firmante.
     *
     * @param kid identificador de la clave
     * @param key clave privada P-256
     * @return firmante
     */
    public static EsSigner of(String kid, PrivateKey key) {
      return new EsSigner(kid, key);
    }

    @Override
    public String toString() {
      return "EsSigner[kid=" + kid + ", key=***]";
    }
  }

  /** Firmante ML-DSA-65 (semilla de 32 bytes). */
  public static final class PqSigner {
    private final String kid;
    private final byte[] seed;

    private PqSigner(String kid, byte[] seed) {
      this.kid = kid;
      this.seed = seed.clone();
    }

    /**
     * Crea un firmante.
     *
     * @param kid identificador de la clave
     * @param seed semilla ML-DSA-65 de 32 bytes
     * @return firmante
     */
    public static PqSigner of(String kid, byte[] seed) {
      return new PqSigner(kid, seed);
    }

    @Override
    public String toString() {
      return "PqSigner[kid=" + kid + ", seed=***]";
    }
  }

  /** Clave de verificación registrada para un {@code kid}; el algoritmo sale de acá. */
  public static final class VerifyKey {
    private final JwsAlg alg;
    private final byte[] x;
    private final byte[] y;
    private final byte[] publicKey;

    private VerifyKey(JwsAlg alg, byte[] x, byte[] y, byte[] publicKey) {
      this.alg = alg;
      this.x = x;
      this.y = y;
      this.publicKey = publicKey;
    }

    /**
     * Clave ES256.
     *
     * @param x coordenada x (32 bytes)
     * @param y coordenada y (32 bytes)
     * @return clave
     */
    public static VerifyKey es256(byte[] x, byte[] y) {
      return new VerifyKey(JwsAlg.ES256, x.clone(), y.clone(), null);
    }

    /**
     * Clave ML-DSA-65.
     *
     * @param publicKey clave pública de 1952 bytes
     * @return clave
     */
    public static VerifyKey mlDsa65(byte[] publicKey) {
      return new VerifyKey(JwsAlg.ML_DSA_65, null, null, publicKey.clone());
    }

    JwsAlg alg() {
      return alg;
    }
  }

  /** Resolución de claves por {@code kid}. */
  public interface KeyResolver {
    /**
     * Busca la clave registrada.
     *
     * @param kid identificador del header
     * @return la clave o {@code null} si no existe
     */
    VerifyKey resolve(String kid);
  }

  /** Resultado de una verificación. */
  public static final class Verified {
    private final List<JwsAlg> algorithms;
    private final byte[] payload;
    private final String payloadB64;

    Verified(List<JwsAlg> algorithms, byte[] payload, String payloadB64) {
      this.algorithms = Collections.unmodifiableList(algorithms);
      this.payload = payload;
      this.payloadB64 = payloadB64;
    }

    /**
     * Algoritmos verificados, en el orden del perfil.
     *
     * @return lista inmutable
     */
    public List<JwsAlg> algorithms() {
      return algorithms;
    }

    /**
     * Payload decodificado.
     *
     * @return copia
     */
    public byte[] payload() {
      return payload.clone();
    }

    /**
     * Payload en {@code b64u}.
     *
     * @return texto
     */
    public String payloadB64() {
      return payloadB64;
    }
  }

  // ------------------------------------------------------------------ firmar

  private static byte[] ascii(String s) {
    return s.getBytes(StandardCharsets.US_ASCII);
  }

  private static byte[] utf8(String s) {
    return s.getBytes(StandardCharsets.UTF_8);
  }

  private static String header(JwsAlg alg, String kid, String typ) {
    // Orden fijo de miembros y JSON compacto: lo que producen Node y la referencia.
    return "{\"alg\":"
        + Json.quote(alg.wire())
        + ",\"kid\":"
        + Json.quote(kid)
        + ",\"typ\":"
        + Json.quote(typ)
        + "}";
  }

  private static String sign(
      JwsAlg alg, EsSigner es, PqSigner pq, String protectedB64, String payloadB64) {
    byte[] input = ascii(protectedB64 + "." + payloadB64);
    if (alg == JwsAlg.ES256) {
      if (es == null) {
        throw new GuardianException("INVALID_ARGUMENT");
      }
      return B64u.encode(EcdsaP256.sign(es.key, input));
    }
    if (pq == null) {
      throw new GuardianException("INVALID_ARGUMENT");
    }
    return B64u.encode(MlDsa65.sign(pq.seed, input));
  }

  /**
   * JWS en serialización JSON general con dos firmas: ES256 primero y después ML-DSA-65.
   *
   * @param payload payload
   * @param typ valor de {@code typ} (p. ej. {@code at+jwt})
   * @param es firmante ES256
   * @param pq firmante ML-DSA-65
   * @return documento JSON
   */
  public static String signJson(byte[] payload, String typ, EsSigner es, PqSigner pq) {
    String p64 = B64u.encode(payload);
    String h1 = B64u.encode(utf8(header(JwsAlg.ES256, es.kid, typ)));
    String h2 = B64u.encode(utf8(header(JwsAlg.ML_DSA_65, pq.kid, typ)));
    return "{\"payload\":\""
        + p64
        + "\",\"signatures\":["
        + "{\"protected\":\""
        + h1
        + "\",\"signature\":\""
        + sign(JwsAlg.ES256, es, pq, h1, p64)
        + "\"},"
        + "{\"protected\":\""
        + h2
        + "\",\"signature\":\""
        + sign(JwsAlg.ML_DSA_65, es, pq, h2, p64)
        + "\"}]}";
  }

  /**
   * JWS compacto de un solo algoritmo ({@code classic}: ES256; {@code pq}: ML-DSA-65).
   *
   * @param alg algoritmo
   * @param payload payload
   * @param typ valor de {@code typ}
   * @param es firmante ES256 (para ES256)
   * @param pq firmante ML-DSA-65 (para ML-DSA-65)
   * @return token compacto
   */
  public static String signCompact(
      JwsAlg alg, byte[] payload, String typ, EsSigner es, PqSigner pq) {
    String kid = alg == JwsAlg.ES256 ? (es == null ? null : es.kid) : (pq == null ? null : pq.kid);
    if (kid == null) {
      throw new GuardianException("INVALID_ARGUMENT");
    }
    String h = B64u.encode(utf8(header(alg, kid, typ)));
    String p64 = B64u.encode(payload);
    return h + "." + p64 + "." + sign(alg, es, pq, h, p64);
  }

  /**
   * JWS compacto ES256 con la firma ML-DSA-65 en el parámetro de header {@code pqs} (§4).
   *
   * @param payload payload
   * @param typ valor de {@code typ}
   * @param es firmante ES256
   * @param pq firmante ML-DSA-65
   * @return token compacto
   */
  public static String signCompactPqs(byte[] payload, String typ, EsSigner es, PqSigner pq) {
    String p64 = B64u.encode(payload);
    String h0 = header(JwsAlg.ES256, es.kid, typ);
    h0 = h0.substring(0, h0.length() - 1) + ",\"pqk\":" + Json.quote(pq.kid) + "}";
    String pqs = B64u.encode(MlDsa65.sign(pq.seed, ascii(B64u.encode(utf8(h0)) + "." + p64)));
    String h = B64u.encode(utf8(h0.substring(0, h0.length() - 1) + ",\"pqs\":\"" + pqs + "\"}"));
    return h + "." + p64 + "." + sign(JwsAlg.ES256, es, pq, h, p64);
  }

  // ------------------------------------------------------------------ verificar

  private static final class Entry {
    final JwsAlg alg;
    final String kid;
    final String protectedB64;
    final byte[] sig;

    Entry(JwsAlg alg, String kid, String protectedB64, byte[] sig) {
      this.alg = alg;
      this.kid = kid;
      this.protectedB64 = protectedB64;
      this.sig = sig;
    }
  }

  private static final class Protected {
    final Map<String, Object> header;
    final JwsAlg alg;
    final String kid;
    final String typ;
    final String text;

    Protected(Map<String, Object> header, JwsAlg alg, String kid, String typ, String text) {
      this.header = header;
      this.alg = alg;
      this.kid = kid;
      this.typ = typ;
      this.text = text;
    }
  }

  private static byte[] b64(Object value) {
    if (!(value instanceof String)) {
      throw new GuardianException("BAD_JWS");
    }
    try {
      return B64u.decode((String) value);
    } catch (GuardianException e) {
      throw new GuardianException("BAD_JWS");
    }
  }

  private static Object json(String text) {
    try {
      return Json.parse(text);
    } catch (GuardianException e) {
      throw new GuardianException("BAD_JWS");
    }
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
      throw new GuardianException("BAD_JWS");
    }
  }

  @SuppressWarnings("unchecked")
  private static Protected parseProtected(Object protectedB64) {
    byte[] raw = b64(protectedB64);
    String text = strictUtf8(raw);
    Object h = json(text);
    if (!(h instanceof Map)) {
      throw new GuardianException("BAD_JWS");
    }
    Map<String, Object> header = (Map<String, Object>) h;
    if (header.containsKey("crit")) {
      throw new GuardianException("UNSUPPORTED_CRIT");
    }
    Object algText = header.get("alg");
    JwsAlg alg = algText instanceof String ? JwsAlg.parseOrNull((String) algText) : null;
    if (alg == null) {
      throw new GuardianException("UNSUPPORTED_ALG");
    }
    Object kid = header.get("kid");
    Object typ = header.get("typ");
    if (!(kid instanceof String) || !(typ instanceof String)) {
      throw new GuardianException("BAD_JWS");
    }
    return new Protected(header, alg, (String) kid, (String) typ, text);
  }

  private static VerifyKey registeredKey(KeyResolver keys, String kid, JwsAlg alg) {
    VerifyKey key = keys.resolve(kid);
    if (key == null) {
      throw new GuardianException("UNKNOWN_KID");
    }
    if (key.alg != alg) {
      throw new GuardianException("ALG_MISMATCH");
    }
    return key;
  }

  private static boolean checkSig(VerifyKey key, byte[] input, byte[] sig) {
    if (key.alg == JwsAlg.ES256) {
      try {
        PublicKey pub = EcdsaP256.publicKey(key.x, key.y);
        return EcdsaP256.verify(pub, input, sig);
      } catch (GuardianException e) {
        return false;
      }
    }
    return MlDsa65.verify(key.publicKey, input, sig);
  }

  /**
   * Verifica un JWS (JSON general o compacto, con o sin {@code pqs}) con el perfil dado.
   *
   * @param token token
   * @param profile nombre del perfil del verificador ({@code classic}, {@code hybrid}, {@code pq})
   * @param keys registro de claves por {@code kid}
   * @return algoritmos verificados y payload
   * @throws GuardianException {@code UNKNOWN_PROFILE}, {@code BAD_JWS}, {@code UNSUPPORTED_ALG},
   *     {@code UNSUPPORTED_CRIT}, {@code UNKNOWN_KID}, {@code ALG_MISMATCH}, {@code
   *     INVALID_SIGNATURE}, {@code CLASSIC_SIGNATURE_MISSING} o {@code PQ_SIGNATURE_MISSING}
   */
  public static Verified verify(String token, String profile, KeyResolver keys) {
    return verify(token, PqProfile.parse(profile), keys);
  }

  /**
   * Verifica un JWS con un perfil ya resuelto.
   *
   * @param token token
   * @param profile perfil del verificador
   * @param keys registro de claves por {@code kid}
   * @return algoritmos verificados y payload
   */
  @SuppressWarnings("unchecked")
  public static Verified verify(String token, PqProfile profile, KeyResolver keys) {
    List<Entry> entries = new ArrayList<Entry>();
    String pqsKid = null;
    String pqsH0B64 = null;
    byte[] pqsSig = null;
    String p64;
    if (token.replaceFirst("^\\s+", "").startsWith("{")) {
      Object doc = json(token);
      if (!(doc instanceof Map)) {
        throw new GuardianException("BAD_JWS");
      }
      Map<String, Object> d = (Map<String, Object>) doc;
      Object payload = d.get("payload");
      Object sigs = d.get("signatures");
      if (d.size() != 2
          || !(payload instanceof String)
          || !(sigs instanceof List)
          || ((List<Object>) sigs).size() < 1
          || ((List<Object>) sigs).size() > 4) {
        throw new GuardianException("BAD_JWS");
      }
      p64 = (String) payload;
      b64(p64);
      Set<String> typs = new HashSet<String>();
      for (Object s : (List<Object>) sigs) {
        if (!(s instanceof Map) || ((Map<String, Object>) s).size() != 2) {
          throw new GuardianException("BAD_JWS");
        }
        Map<String, Object> m = (Map<String, Object>) s;
        Object prot = m.get("protected");
        Object sigText = m.get("signature");
        if (prot == null || sigText == null) {
          throw new GuardianException("BAD_JWS");
        }
        Protected p = parseProtected(prot);
        byte[] sig = b64(sigText);
        typs.add(p.typ);
        entries.add(new Entry(p.alg, p.kid, (String) prot, sig));
      }
      Set<JwsAlg> algs = new HashSet<JwsAlg>();
      for (Entry e : entries) {
        algs.add(e.alg);
      }
      if (typs.size() != 1 || algs.size() != entries.size()) {
        throw new GuardianException("BAD_JWS");
      }
    } else {
      String[] parts = token.split("\\.", -1);
      if (parts.length != 3) {
        throw new GuardianException("BAD_JWS");
      }
      Protected p = parseProtected(parts[0]);
      p64 = parts[1];
      b64(p64);
      entries.add(new Entry(p.alg, p.kid, parts[0], b64(parts[2])));
      if (p.header.containsKey("pqs")) {
        Matcher m = PQS_TAIL.matcher(p.text);
        Object pqk = p.header.get("pqk");
        if (!m.matches() || !(pqk instanceof String) || p.alg != JwsAlg.ES256) {
          throw new GuardianException("BAD_JWS");
        }
        pqsKid = (String) pqk;
        pqsH0B64 = B64u.encode(utf8(m.group(1) + "}"));
        pqsSig = b64(m.group(2));
      }
    }
    List<JwsAlg> verified = new ArrayList<JwsAlg>();
    for (JwsAlg alg : profile.signatureAlgs()) {
      Entry found = null;
      for (Entry e : entries) {
        if (e.alg == alg) {
          found = e;
          break;
        }
      }
      if (found != null) {
        VerifyKey key = registeredKey(keys, found.kid, alg);
        if (!checkSig(key, ascii(found.protectedB64 + "." + p64), found.sig)) {
          throw new GuardianException("INVALID_SIGNATURE");
        }
      } else if (alg == JwsAlg.ML_DSA_65 && pqsKid != null) {
        VerifyKey key = registeredKey(keys, pqsKid, alg);
        if (!checkSig(key, ascii(pqsH0B64 + "." + p64), pqsSig)) {
          throw new GuardianException("INVALID_SIGNATURE");
        }
      } else {
        throw new GuardianException(
            alg == JwsAlg.ML_DSA_65 ? "PQ_SIGNATURE_MISSING" : "CLASSIC_SIGNATURE_MISSING");
      }
      verified.add(alg);
    }
    return new Verified(verified, B64u.decode(p64), p64);
  }
}
