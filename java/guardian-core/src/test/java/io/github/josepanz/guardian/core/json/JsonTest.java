package io.github.josepanz.guardian.core.json;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.josepanz.guardian.core.GuardianException;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** Parser JSON estricto: claves duplicadas, texto sobrante y tipos numéricos. */
class JsonTest {

  @Test
  void parseaEnterosComoLongYConservaElOrden() {
    Map<String, Object> m =
        Json.parseObject("{\"b\":1,\"a\":[true,null,\"x\"],\"c\":1.5,\"d\":-3}");
    assertThat(m.keySet()).containsExactly("b", "a", "c", "d");
    assertThat(m.get("b")).isEqualTo(1L);
    assertThat(m.get("c")).isEqualTo(1.5d);
    assertThat(m.get("d")).isEqualTo(-3L);
    assertThat((List<?>) m.get("a")).isEqualTo(Arrays.<Object>asList(true, null, "x"));
  }

  @Test
  void rechazaDuplicadosYBasura() {
    for (String bad :
        Arrays.asList(
            "{\"a\":1,\"a\":2}", "{\"a\":1} x", "{\"a\":01}", "{'a':1}", "{\"a\":}", "[1,]", "")) {
      assertThatThrownBy(() -> Json.parse(bad))
          .isInstanceOf(GuardianException.class)
          .extracting("code")
          .isEqualTo("BAD_JSON");
    }
  }

  @Test
  void quoteEscapaControlesPeroNoElUnicode() {
    assertThat(Json.quote("a\"b\\c\nñ\u0001")).isEqualTo("\"a\\\"b\\\\c\\nñ\\u0001\"");
  }
}
