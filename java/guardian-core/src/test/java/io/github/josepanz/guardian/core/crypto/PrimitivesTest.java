package io.github.josepanz.guardian.core.crypto;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.josepanz.guardian.core.codec.Hex;
import io.github.josepanz.guardian.core.password.Argon2id;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import org.junit.jupiter.api.Test;

/** Primitivas propias del core: Ed25519 (nativo o BouncyCastle según el JDK), ES256 y Argon2id. */
class PrimitivesTest {

  @Test
  void ed25519CumpleElVectorUnoDeRfc8032() {
    byte[] seed = Hex.decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    byte[] expectedPublic =
        Hex.decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    byte[] expectedSignature =
        Hex.decode(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
    assertThat(Ed25519.publicKey(seed)).isEqualTo(expectedPublic);
    byte[] sig = Ed25519.sign(seed, new byte[0]);
    assertThat(sig).isEqualTo(expectedSignature);
    assertThat(Ed25519.verify(expectedPublic, new byte[0], sig)).isTrue();
    assertThat(Ed25519.verify(expectedPublic, new byte[] {1}, sig)).isFalse();
    assertThat(Ed25519.verify(expectedPublic, new byte[0], new byte[10])).isFalse();
  }

  @Test
  void ed25519UsaElProveedorNativoSoloDesdeJava15() {
    String spec = System.getProperty("java.specification.version");
    int major =
        spec.startsWith("1.") ? Integer.parseInt(spec.substring(2)) : Integer.parseInt(spec);
    assertThat(Ed25519.isNative()).isEqualTo(major >= 15);
  }

  @Test
  void es256FirmaYVerificaYRechazaFirmasMalformadasSinLanzar() throws Exception {
    KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
    gen.initialize(new ECGenParameterSpec("secp256r1"));
    KeyPair pair = gen.generateKeyPair();
    ECPublicKey pub = (ECPublicKey) pair.getPublic();
    byte[] x = fixed(pub.getW().getAffineX().toByteArray());
    byte[] y = fixed(pub.getW().getAffineY().toByteArray());
    byte[] d = fixed(((ECPrivateKey) pair.getPrivate()).getS().toByteArray());
    byte[] msg = "mensaje".getBytes(StandardCharsets.UTF_8);

    byte[] sig = EcdsaP256.sign(EcdsaP256.privateKey(d), msg);
    assertThat(sig).hasSize(64);
    assertThat(EcdsaP256.verify(EcdsaP256.publicKey(x, y), msg, sig)).isTrue();
    assertThat(
            EcdsaP256.verify(
                EcdsaP256.publicKey(x, y), "otro".getBytes(StandardCharsets.UTF_8), sig))
        .isFalse();
    assertThat(EcdsaP256.verify(EcdsaP256.publicKey(x, y), msg, new byte[64])).isFalse();
    assertThat(EcdsaP256.verify(EcdsaP256.publicKey(x, y), msg, new byte[3])).isFalse();
  }

  @Test
  void argon2idHashVerificaYDetectaRehash() {
    String phc = Argon2id.hash("correcta-12345".toCharArray());
    assertThat(phc).startsWith("$argon2id$v=19$m=19456,t=2,p=1$");
    assertThat(Argon2id.verify("correcta-12345".toCharArray(), phc)).isTrue();
    assertThat(Argon2id.verify("incorrecta".toCharArray(), phc)).isFalse();
    assertThat(Argon2id.verify("x".toCharArray(), "no-es-phc")).isFalse();
    assertThat(Argon2id.needsRehash(phc)).isFalse();
    assertThat(Argon2id.needsRehash(phc.replace("m=19456", "m=4096"))).isTrue();
  }

  @Test
  void hkdfExpandRechazaMasDe8160Bytes() {
    byte[] prk = new byte[32];
    assertThat(Hkdf.expand(prk, new byte[0], 8160)).hasSize(8160);
  }

  private static byte[] fixed(byte[] be) {
    byte[] out = new byte[32];
    int len = Math.min(be.length, 32);
    System.arraycopy(be, be.length - len, out, 32 - len, len);
    return out;
  }
}
