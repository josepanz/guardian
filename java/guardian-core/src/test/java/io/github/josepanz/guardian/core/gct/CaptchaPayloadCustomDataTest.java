package io.github.josepanz.guardian.core.gct;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.josepanz.guardian.core.GuardianException;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;

class CaptchaPayloadCustomDataTest {

  private static Map<String, Object> raw() {
    Map<String, Object> m = new LinkedHashMap<String, Object>();
    m.put("v", 1L);
    m.put("sid", "sitio");
    m.put("cid", "c1");
    m.put("kind", "pow");
    m.put("lvl", 0L);
    m.put("act", "login");
    m.put("host", "app.example.com");
    m.put("ipH", "");
    m.put("iat", 1000L);
    m.put("exp", 1300L);
    return m;
  }

  @Test
  void cdataEsOpcionalYVaAlFinal() {
    CaptchaPayload without = CaptchaPayload.fromMap(raw(), true);
    assertThat(without.customData()).isNull();
    assertThat(without.toJson()).doesNotContain("cdata");
    Map<String, Object> m = raw();
    m.put("cdata", "pedido-42");
    CaptchaPayload with = CaptchaPayload.fromMap(m, true);
    assertThat(with.customData()).isEqualTo("pedido-42");
    assertThat(with.toJson()).endsWith(",\"cdata\":\"pedido-42\"}");
  }

  @Test
  void cdataVacioOClaveAjenaEsPayloadInvalido() {
    Map<String, Object> empty = raw();
    empty.put("cdata", "");
    assertThatThrownBy(() -> CaptchaPayload.fromMap(empty, false))
        .isInstanceOf(GuardianException.class);
    Map<String, Object> extra = raw();
    extra.put("otra", "x");
    assertThatThrownBy(() -> CaptchaPayload.fromMap(extra, false))
        .isInstanceOf(GuardianException.class);
  }
}
