package io.github.josepanz.guardian.core.pq;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.codec.B64u;
import io.github.josepanz.guardian.core.codec.Hex;
import io.github.josepanz.guardian.core.codec.Lp;
import io.github.josepanz.guardian.core.crypto.AesGcm;
import io.github.josepanz.guardian.core.crypto.Bytes;
import io.github.josepanz.guardian.core.crypto.Hkdf;
import io.github.josepanz.guardian.core.gkd.Gkd1;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Collection;
import java.util.regex.Pattern;

/**
 * GHE-1: envelope híbrido/post-cuántico (spec/GHE-1.md). Patrón: strategy por KEM ({@code xwing},
 * {@code mlkem1024}) detrás de un esquema HPKE-base: encapsular, HKDF con info ligado al contexto y
 * AES-256-GCM. Funciones puras; el IV y la encapsulación salen de {@code SecureRandom} y las
 * variantes con valores inyectados son solo para vectores.
 */
public final class Ghe1 {

  private static final Pattern KEM_WIRE = Pattern.compile("[a-z0-9]{1,32}");
  private static final SecureRandom RANDOM = new SecureRandom();
  private static final byte[] SALT = sha256("guardian/ghe/1");

  private Ghe1() {}

  /** Par de claves del destinatario: pública y semilla privada. */
  public static final class KeyPair {
    private final byte[] publicKey;
    private final byte[] privateKey;

    KeyPair(byte[] publicKey, byte[] privateKey) {
      this.publicKey = publicKey;
      this.privateKey = privateKey;
    }

    /**
     * Clave pública.
     *
     * @return copia
     */
    public byte[] publicKey() {
      return publicKey.clone();
    }

    /**
     * Semilla privada (32 bytes {@code xwing}, 64 bytes {@code mlkem1024}). El llamador debe
     * borrarla.
     *
     * @return copia
     */
    public byte[] privateKey() {
      return privateKey.clone();
    }

    @Override
    public String toString() {
      return "Ghe1.KeyPair[privateKey=***]";
    }
  }

  private static byte[] sha256(String text) {
    try {
      return MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8));
    } catch (NoSuchAlgorithmException e) {
      throw new ExceptionInInitializerError(e);
    }
  }

  /**
   * Genera un par de claves del KEM.
   *
   * @param kem KEM
   * @return par con semilla de CSPRNG
   */
  public static KeyPair generateKeyPair(KemId kem) {
    byte[] seed = new byte[kem.seedLength()];
    RANDOM.nextBytes(seed);
    return new KeyPair(publicKey(kem, seed), seed);
  }

  /**
   * Clave pública a partir de la semilla privada.
   *
   * @param kem KEM
   * @param privateKey semilla privada
   * @return clave pública
   * @throws GuardianException {@code BAD_KEY_LENGTH}
   */
  public static byte[] publicKey(KemId kem, byte[] privateKey) {
    if (privateKey.length != kem.seedLength()) {
      throw new GuardianException("BAD_KEY_LENGTH");
    }
    if (kem == KemId.XWING) {
      return XWing.publicKey(privateKey);
    }
    return MlKem.keygen("ML-KEM-1024", privateKey).encapsulationKey();
  }

  private static boolean hasControl(String s) {
    return Gkd1.hasControl(s);
  }

  private static void checkContext(String context) {
    if (context == null
        || context.isEmpty()
        || hasControl(context)
        || context.getBytes(StandardCharsets.UTF_8).length > 255) {
      throw new GuardianException("INVALID_CONTEXT");
    }
  }

  private static byte[] info(String kemId, String context) {
    return Lp.builder().raw("ghe1").lp(kemId).lp(context).build();
  }

  private static byte[] aad(String kemId, String context, byte[] kemCt) {
    return Lp.builder().raw("ghe1").lp(kemId).lp(context).lp(kemCt).build();
  }

  private static byte[] deriveKey(byte[] ss, String kemId, String context) {
    byte[] prk = Hkdf.extract(SALT, ss);
    try {
      return Hkdf.expand(prk, info(kemId, context), 32);
    } finally {
      Bytes.wipe(prk);
    }
  }

  private static void checkAllowed(PqProfile profile, Collection<String> allowed, String kemId) {
    Collection<String> list = allowed;
    if (list == null && profile != null) {
      if (profile.kemIds().isEmpty()) {
        throw new GuardianException("PROFILE_FORBIDS");
      }
      java.util.List<String> names = new java.util.ArrayList<String>();
      for (KemId k : profile.kemIds()) {
        names.add(k.wire());
      }
      list = names;
    }
    if (list != null && !list.contains(kemId)) {
      throw new GuardianException("KEM_NOT_ALLOWED");
    }
  }

  /** Resultado detallado de un sellado con valores inyectados (vectores). */
  static final class Sealed {
    final String sharedSecretHex;
    final String keyHex;
    final String aadHex;
    final String envelope;

    Sealed(String sharedSecretHex, String keyHex, String aadHex, String envelope) {
      this.sharedSecretHex = sharedSecretHex;
      this.keyHex = keyHex;
      this.aadHex = aadHex;
      this.envelope = envelope;
    }
  }

  /** Sellado con {@code eseed} e IV inyectados: solo para vectores. */
  static Sealed sealWithRandomness(
      String kemId,
      byte[] recipientPublicKey,
      String context,
      byte[] plaintext,
      PqProfile profile,
      Collection<String> allowed,
      byte[] eseed,
      byte[] iv) {
    checkContext(context);
    KemId kem = KemId.parse(kemId);
    checkAllowed(profile, allowed, kemId);
    if (recipientPublicKey.length != kem.publicKeyLength()) {
      throw new GuardianException("BAD_KEY_LENGTH");
    }
    if (eseed.length != kem.eseedLength()) {
      throw new GuardianException("BAD_SEED_LENGTH");
    }
    if (iv.length != AesGcm.IV_LENGTH) {
      throw new GuardianException("BAD_IV");
    }
    byte[] ss;
    byte[] ct;
    if (kem == KemId.XWING) {
      XWing.Encapsulation e = XWing.encapsulateDerand(recipientPublicKey, eseed);
      ss = e.sharedSecret();
      ct = e.ciphertext();
    } else {
      MlKem.Encapsulation e = MlKem.encapsDerand("ML-KEM-1024", recipientPublicKey, eseed);
      ss = e.sharedSecret();
      ct = e.ciphertext();
    }
    byte[] key = deriveKey(ss, kemId, context);
    byte[] aad = aad(kemId, context, ct);
    try {
      byte[] body = AesGcm.encrypt(key, iv, aad, plaintext);
      String envelope =
          "ghe1." + kemId + "." + B64u.encode(ct) + "." + B64u.encode(iv) + "." + B64u.encode(body);
      return new Sealed(Hex.encode(ss), Hex.encode(key), Hex.encode(aad), envelope);
    } finally {
      Bytes.wipe(ss);
      Bytes.wipe(key);
    }
  }

  /**
   * Sella {@code plaintext} para el destinatario, sin restricción de perfil.
   *
   * @param kem KEM del destinatario
   * @param recipientPublicKey clave pública
   * @param context contexto (no vacío, hasta 255 bytes UTF-8, sin caracteres de control)
   * @param plaintext datos
   * @return sobre {@code ghe1.<kemId>.<kemCt>.<iv>.<ct>}
   */
  public static String seal(
      KemId kem, byte[] recipientPublicKey, String context, byte[] plaintext) {
    return seal(kem, recipientPublicKey, context, plaintext, null);
  }

  /**
   * Sella restringido a un perfil: {@code classic} no ofrece KEM ({@code PROFILE_FORBIDS}) y un KEM
   * fuera del perfil es {@code KEM_NOT_ALLOWED}.
   *
   * @param kem KEM del destinatario
   * @param recipientPublicKey clave pública
   * @param context contexto
   * @param plaintext datos
   * @param profile perfil que restringe (o {@code null})
   * @return sobre GHE-1
   */
  public static String seal(
      KemId kem, byte[] recipientPublicKey, String context, byte[] plaintext, PqProfile profile) {
    byte[] eseed = new byte[kem.eseedLength()];
    byte[] iv = new byte[AesGcm.IV_LENGTH];
    RANDOM.nextBytes(eseed);
    RANDOM.nextBytes(iv);
    try {
      return sealWithRandomness(
              kem.wire(), recipientPublicKey, context, plaintext, profile, null, eseed, iv)
          .envelope;
    } finally {
      Bytes.wipe(eseed);
    }
  }

  /**
   * {@code kemId} de un sobre sin abrirlo (para elegir la clave del destinatario).
   *
   * @param envelope sobre
   * @return identificador del KEM
   * @throws GuardianException {@code BAD_FORMAT}
   */
  public static String kemId(String envelope) {
    String[] parts = envelope.split("\\.", -1);
    if (parts.length != 5 || !"ghe1".equals(parts[0]) || !KEM_WIRE.matcher(parts[1]).matches()) {
      throw new GuardianException("BAD_FORMAT");
    }
    return parts[1];
  }

  /**
   * Abre un sobre sin restricción de perfil.
   *
   * @param envelope sobre
   * @param recipientPrivateKey semilla privada
   * @param context contexto con el que se selló
   * @return plaintext (el llamador debe borrarlo)
   */
  public static byte[] open(String envelope, byte[] recipientPrivateKey, String context) {
    return open(envelope, recipientPrivateKey, context, null, null);
  }

  /**
   * Abre un sobre exigiendo que su KEM pertenezca al perfil.
   *
   * @param envelope sobre
   * @param recipientPrivateKey semilla privada
   * @param context contexto
   * @param profile perfil que restringe
   * @return plaintext
   */
  public static byte[] open(
      String envelope, byte[] recipientPrivateKey, String context, PqProfile profile) {
    return open(envelope, recipientPrivateKey, context, profile, null);
  }

  /**
   * Abre un sobre con una lista explícita de {@code kemId} permitidos.
   *
   * @param envelope sobre
   * @param recipientPrivateKey semilla privada
   * @param context contexto
   * @param profile perfil (se ignora si hay lista) o {@code null}
   * @param allowedKemIds identificadores permitidos o {@code null}
   * @return plaintext
   * @throws GuardianException {@code BAD_FORMAT}, {@code UNKNOWN_KEM}, {@code KEM_NOT_ALLOWED},
   *     {@code INVALID_CONTEXT}, {@code BAD_KEY_LENGTH} o {@code DECRYPT_FAILED}
   */
  public static byte[] open(
      String envelope,
      byte[] recipientPrivateKey,
      String context,
      PqProfile profile,
      Collection<String> allowedKemIds) {
    String kemId = kemId(envelope);
    String[] parts = envelope.split("\\.", -1);
    byte[] kemCt;
    byte[] iv;
    byte[] body;
    try {
      kemCt = B64u.decode(parts[2]);
      iv = B64u.decode(parts[3]);
      body = B64u.decode(parts[4]);
    } catch (GuardianException e) {
      throw new GuardianException("BAD_FORMAT");
    }
    KemId kem = KemId.parse(kemId);
    checkAllowed(profile, allowedKemIds, kemId);
    if (kemCt.length != kem.ciphertextLength()
        || iv.length != AesGcm.IV_LENGTH
        || body.length < AesGcm.TAG_LENGTH) {
      throw new GuardianException("BAD_FORMAT");
    }
    checkContext(context);
    if (recipientPrivateKey.length != kem.seedLength()) {
      throw new GuardianException("BAD_KEY_LENGTH");
    }
    byte[] ss;
    if (kem == KemId.XWING) {
      ss = XWing.decapsulate(kemCt, recipientPrivateKey);
    } else {
      byte[] dk = MlKem.keygen("ML-KEM-1024", recipientPrivateKey).decapsulationKey();
      try {
        ss = MlKem.decaps("ML-KEM-1024", dk, kemCt);
      } finally {
        Bytes.wipe(dk);
      }
    }
    byte[] key = deriveKey(ss, kemId, context);
    try {
      return AesGcm.decrypt(key, iv, aad(kemId, context, kemCt), body);
    } finally {
      Bytes.wipe(ss);
      Bytes.wipe(key);
    }
  }
}
