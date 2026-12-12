package io.github.josepanz.guardian.core.sss;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.josepanz.guardian.core.GuardianException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Random;
import org.junit.jupiter.api.Test;

/**
 * Propiedades de SSS-1 con CSPRNG real: cualquier subconjunto de k shares recupera; k-1 no
 * alcanzan.
 */
class Sss1PropertiesTest {

  private final SecureRandom random = new SecureRandom();

  @Test
  void cualquierSubconjuntoDeKSharesRecuperaElSecreto() {
    for (int round = 0; round < 25; round++) {
      int n = 2 + random.nextInt(8);
      int k = 2 + random.nextInt(n - 1);
      byte[] secret = new byte[16 + random.nextInt(48)];
      random.nextBytes(secret);
      List<Share> shares = Sss1.split(secret, k, n);
      assertThat(shares).hasSize(n);
      List<String> texts = new ArrayList<String>();
      for (Share s : shares) {
        texts.add(s.encode());
      }
      Collections.shuffle(texts, new Random(round));
      assertThat(Sss1.combine(texts.subList(0, k))).isEqualTo(secret);
      assertThat(Sss1.combine(texts)).isEqualTo(secret);
      assertThatThrownBy(() -> Sss1.combine(texts.subList(0, k - 1)))
          .isInstanceOf(GuardianException.class)
          .extracting("code")
          .isEqualTo("INSUFFICIENT_SHARES");
    }
  }

  @Test
  void dosRepartosDelMismoSecretoNoSeMezclan() {
    byte[] secret = new byte[32];
    random.nextBytes(secret);
    List<Share> a = Sss1.split(secret, 2, 3);
    List<Share> b = Sss1.split(secret, 2, 3);
    assertThatThrownBy(
            () -> Sss1.combine(java.util.Arrays.asList(a.get(0).encode(), b.get(1).encode())))
        .isInstanceOf(GuardianException.class)
        .extracting("code")
        .isEqualTo("SET_MISMATCH");
  }

  @Test
  void losComponentesXorRecuperanLaRoot() {
    byte[] root = new byte[32];
    random.nextBytes(root);
    List<Xor1.Component> comps = Xor1.split(root, 4);
    List<String> texts = new ArrayList<String>();
    for (Xor1.Component c : comps) {
      texts.add(c.encoded());
    }
    assertThat(Xor1.combine(texts, null)).isEqualTo(root);
    assertThatThrownBy(() -> Xor1.combine(texts.subList(0, 3), null))
        .isInstanceOf(GuardianException.class)
        .extracting("code")
        .isEqualTo("INSUFFICIENT_COMPONENTS");
  }

  @Test
  void toStringNoExponeMaterial() {
    byte[] secret = new byte[32];
    random.nextBytes(secret);
    Share s = Sss1.split(secret, 2, 2).get(0);
    assertThat(s.toString()).contains("***").doesNotContain(s.encode());
    Xor1.Component c = Xor1.split(secret, 2).get(0);
    assertThat(c.toString()).contains("***").doesNotContain(c.encoded());
  }

  @Test
  void gf256CumpleLasPropiedadesDeCuerpo() {
    for (int a = 1; a < 256; a++) {
      assertThat(Gf256.mul(a, Gf256.inv(a))).isEqualTo(1);
      assertThat(Gf256.mul(a, 1)).isEqualTo(a);
      assertThat(Gf256.mul(a, 0)).isEqualTo(0);
    }
  }
}
