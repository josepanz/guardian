package io.github.josepanz.guardian.core.codec;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.josepanz.guardian.core.GuardianException;
import java.security.SecureRandom;
import java.util.Arrays;
import org.junit.jupiter.api.Test;

/** Propiedades de los codecs: round-trip aleatorio y rechazo de formas no canónicas. */
class CodecTest {

  private final SecureRandom random = new SecureRandom();

  @Test
  void b64uHaceRoundTripConCualquierLargo() {
    for (int len = 0; len < 80; len++) {
      byte[] data = new byte[len];
      random.nextBytes(data);
      String text = B64u.encode(data);
      assertThat(B64u.decode(text)).isEqualTo(data);
      assertThat(text).doesNotContain("=").doesNotContain("+").doesNotContain("/");
    }
  }

  @Test
  void b64uRechazaPaddingAlfabetoAjenoYBitsSobrantes() {
    for (String bad : Arrays.asList("AA==", "AA+A", "AA/A", "A", "AB", "AA A", "AAÑA")) {
      assertThatThrownBy(() -> B64u.decode(bad))
          .isInstanceOf(GuardianException.class)
          .extracting("code")
          .isEqualTo("BAD_ENCODING");
    }
  }

  @Test
  void b62HaceRoundTripConRellenoACero() {
    for (int i = 0; i < 200; i++) {
      byte[] data = new byte[12];
      random.nextBytes(data);
      String text = B62.encode(data, 17);
      assertThat(text).hasSize(17);
      assertThat(B62.decode(text)).isEqualTo(new java.math.BigInteger(1, data));
    }
    assertThat(B62.encode(new byte[] {0}, 5)).isEqualTo("00000");
  }

  @Test
  void b62RechazaValoresQueNoCaben() {
    assertThatThrownBy(() -> B62.encode(new byte[] {(byte) 0xFF, (byte) 0xFF}, 2))
        .isInstanceOf(GuardianException.class)
        .extracting("code")
        .isEqualTo("B62_OVERFLOW");
  }

  @Test
  void lpPrefijaLongitudBigEndianYRechazaExcesos() {
    assertThat(Hex.encode(Lp.builder().lp("ab").lp("").build())).isEqualTo("0002616200" + "00");
    assertThatThrownBy(() -> Lp.builder().lp(new byte[65536]))
        .isInstanceOf(GuardianException.class)
        .extracting("code")
        .isEqualTo("LP_TOO_LONG");
  }

  @Test
  void hexRechazaLargoImparYCaracteresInvalidos() {
    assertThat(Hex.decode("0aFf")).containsExactly(0x0a, (byte) 0xff);
    assertThatThrownBy(() -> Hex.decode("abc")).isInstanceOf(GuardianException.class);
    assertThatThrownBy(() -> Hex.decode("zz")).isInstanceOf(GuardianException.class);
  }
}
