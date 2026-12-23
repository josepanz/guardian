package io.github.josepanz.guardian.core.pipeline;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** Atributos extensibles del token (claim {@code ext}): solo valores planos, lectura tipada. */
class PrincipalAttributesTest {

  private static Principal resolve(Object ext) {
    Map<String, Object> claims = new HashMap<String, Object>();
    claims.put("sub", "u1");
    claims.put("scope", "openid profile");
    if (ext != null) {
      claims.put("ext", ext);
    }
    return new DefaultPrincipalResolver().resolve(new VerifiedCredential("bearer", claims));
  }

  @Test
  void leeValoresPlanosYListasDeTextosDelClaimExt() {
    Map<String, Object> ext = new HashMap<String, Object>();
    ext.put("dept", "ventas");
    ext.put("level", 3);
    ext.put("vip", true);
    ext.put("tags", Arrays.asList("a", "b"));
    Principal p = resolve(ext);
    assertThat(p.stringAttribute("dept")).isEqualTo("ventas");
    assertThat(p.numberAttribute("level")).isEqualTo(3);
    assertThat(p.booleanAttribute("vip")).isTrue();
    assertThat(p.listAttribute("tags")).containsExactly("a", "b");
  }

  @Test
  void unTipoDistintoOUnNombreAusenteDaNull() {
    Principal p = resolve(Collections.singletonMap("level", 3));
    assertThat(p.stringAttribute("level")).isNull();
    assertThat(p.booleanAttribute("level")).isNull();
    assertThat(p.listAttribute("level")).isNull();
    assertThat(p.stringAttribute("falta")).isNull();
  }

  @Test
  void descartaObjetosAnidadosListasMixtasNumerosNoFinitosYNombresInvalidos() {
    Map<String, Object> ext = new HashMap<String, Object>();
    ext.put("nested", Collections.singletonMap("a", 1));
    ext.put("mixed", Arrays.<Object>asList("a", 1));
    ext.put("nan", Double.NaN);
    ext.put("inf", Double.POSITIVE_INFINITY);
    ext.put("bad name", "x");
    ext.put("9x", "y");
    ext.put("ok", "bien");
    Principal p = resolve(ext);
    assertThat(p.attributes()).containsOnlyKeys("ok");
  }

  @Test
  void sinExtOConExtQueNoEsUnObjetoLosAtributosQuedanVacios() {
    assertThat(resolve(null).attributes()).isEmpty();
    assertThat(resolve("texto").attributes()).isEmpty();
    assertThat(resolve(Arrays.asList("a")).attributes()).isEmpty();
  }

  @Test
  void losAtributosNoPisanLosClaimsEstandarYSonInmutables() {
    Principal p = resolve(Collections.singletonMap("sub", "otra-persona"));
    assertThat(p.subject()).isEqualTo("u1");
    assertThat(p.attributes()).containsEntry("sub", "otra-persona");
    try {
      p.attributes().put("x", "y");
      org.junit.jupiter.api.Assertions.fail("el mapa debe ser inmutable");
    } catch (UnsupportedOperationException expected) {
      assertThat(expected).isNotNull();
    }
  }

  @Test
  void elConstructorAnteriorSigueSinAtributos() {
    Principal p =
        new Principal(
            "bearer",
            "u",
            "t",
            "c",
            Collections.<String>emptySet(),
            Collections.<String>emptySet(),
            null,
            null);
    assertThat(p.attributes()).isEmpty();
  }
}
