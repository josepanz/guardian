package io.github.josepanz.guardian.core.crypto;

import io.github.josepanz.guardian.core.GuardianException;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;

/**
 * Ed25519 con detección de capacidades en runtime (patrón strategy): JCA nativo si el JDK lo trae
 * (15+), y si no BouncyCastle (API liviana, sin registrar proveedor). Las claves nativas se arman
 * con prefijos DER fijos, así no se referencian clases posteriores a Java 8.
 */
public final class Ed25519 {

  private static final byte[] PKCS8_PREFIX = {
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20
  };
  private static final byte[] X509_PREFIX = {
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00
  };
  private static final boolean NATIVE = detectNative();

  private Ed25519() {}

  private static boolean detectNative() {
    try {
      Signature.getInstance("Ed25519");
      KeyFactory.getInstance("Ed25519");
      return true;
    } catch (GeneralSecurityException e) {
      return false;
    }
  }

  /**
   * Indica si se usa el proveedor nativo del JDK.
   *
   * @return {@code true} con JDK 15 o superior
   */
  public static boolean isNative() {
    return NATIVE;
  }

  /**
   * Clave pública a partir de la semilla de 32 bytes.
   *
   * @param seed semilla privada
   * @return clave pública de 32 bytes
   */
  public static byte[] publicKey(byte[] seed) {
    checkSeed(seed);
    return new Ed25519PrivateKeyParameters(seed, 0).generatePublicKey().getEncoded();
  }

  /**
   * Firma determinista (RFC 8032).
   *
   * @param seed semilla privada de 32 bytes
   * @param message mensaje
   * @return firma de 64 bytes
   */
  public static byte[] sign(byte[] seed, byte[] message) {
    checkSeed(seed);
    if (NATIVE) {
      byte[] der = Bytes.concat(PKCS8_PREFIX, seed);
      try {
        PrivateKey key =
            KeyFactory.getInstance("Ed25519").generatePrivate(new PKCS8EncodedKeySpec(der));
        Signature s = Signature.getInstance("Ed25519");
        s.initSign(key);
        s.update(message);
        return s.sign();
      } catch (GeneralSecurityException e) {
        throw new GuardianException("CRYPTO_FAILURE", "firma Ed25519 falló", e);
      } finally {
        Bytes.wipe(der);
      }
    }
    Ed25519Signer signer = new Ed25519Signer();
    signer.init(true, new Ed25519PrivateKeyParameters(seed, 0));
    signer.update(message, 0, message.length);
    return signer.generateSignature();
  }

  /**
   * Verifica una firma. Una entrada malformada devuelve {@code false}, nunca lanza.
   *
   * @param publicKey clave pública de 32 bytes
   * @param message mensaje
   * @param signature firma de 64 bytes
   * @return {@code true} si la firma es válida
   */
  public static boolean verify(byte[] publicKey, byte[] message, byte[] signature) {
    if (publicKey.length != 32 || signature.length != 64) {
      return false;
    }
    try {
      if (NATIVE) {
        PublicKey key =
            KeyFactory.getInstance("Ed25519")
                .generatePublic(new X509EncodedKeySpec(Bytes.concat(X509_PREFIX, publicKey)));
        Signature s = Signature.getInstance("Ed25519");
        s.initVerify(key);
        s.update(message);
        return s.verify(signature);
      }
      Ed25519Signer signer = new Ed25519Signer();
      signer.init(false, new Ed25519PublicKeyParameters(publicKey, 0));
      signer.update(message, 0, message.length);
      return signer.verifySignature(signature);
    } catch (GeneralSecurityException | RuntimeException e) {
      return false;
    }
  }

  private static void checkSeed(byte[] seed) {
    if (seed.length != 32) {
      throw new GuardianException("INVALID_KEY_LENGTH", "la semilla Ed25519 mide 32 bytes");
    }
  }
}
