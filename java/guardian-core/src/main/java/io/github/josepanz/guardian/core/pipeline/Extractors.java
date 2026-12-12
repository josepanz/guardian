package io.github.josepanz.guardian.core.pipeline;

import java.nio.charset.StandardCharsets;
import java.util.Locale;

/**
 * Extractores estándar (fábrica de strategies). Detectan el tipo por la forma del header; si el
 * request trae más de un tipo de credencial, el pipeline lo rechaza como ambiguo. Si el valor es
 * válido lo decide después el verificador del tipo.
 */
public final class Extractors {

  private Extractors() {}

  /**
   * Extractor de {@code Authorization: Bearer} (y {@code DPoP}, RFC 9449, que lleva el mismo
   * token).
   *
   * @return extractor
   */
  public static CredentialExtractor bearer() {
    return new CredentialExtractor() {
      @Override
      public Credential extract(CredentialRequest r) {
        Credential c = withScheme(r, "bearer ", CredentialType.BEARER);
        return c != null ? c : withScheme(r, "dpop ", CredentialType.BEARER);
      }
    };
  }

  /**
   * Extractor de {@code Authorization: Basic}.
   *
   * @return extractor
   */
  public static CredentialExtractor basic() {
    return new CredentialExtractor() {
      @Override
      public Credential extract(CredentialRequest r) {
        return withScheme(r, "basic ", CredentialType.BASIC);
      }
    };
  }

  /**
   * Extractor de {@code Authorization: GRS1-*}; el valor es el header completo.
   *
   * @return extractor
   */
  public static CredentialExtractor grs1() {
    return new CredentialExtractor() {
      @Override
      public Credential extract(CredentialRequest r) {
        String a = r.header("authorization");
        if (a == null || !a.startsWith("GRS1-")) {
          return null;
        }
        return new Credential(CredentialType.GRS1, a.getBytes(StandardCharsets.UTF_8), r);
      }
    };
  }

  /**
   * Extractor de API key en un header (por defecto {@code x-api-key}).
   *
   * @param headerName nombre del header
   * @return extractor
   */
  public static CredentialExtractor apiKey(final String headerName) {
    return new CredentialExtractor() {
      @Override
      public Credential extract(CredentialRequest r) {
        String v = r.header(headerName);
        return v == null
            ? null
            : new Credential(CredentialType.API_KEY, v.getBytes(StandardCharsets.UTF_8), r);
      }
    };
  }

  private static Credential withScheme(CredentialRequest r, String scheme, String type) {
    String a = r.header("authorization");
    if (a == null || a.length() < scheme.length()) {
      return null;
    }
    if (!a.substring(0, scheme.length()).toLowerCase(Locale.ROOT).equals(scheme)) {
      return null;
    }
    return new Credential(type, a.substring(scheme.length()).getBytes(StandardCharsets.UTF_8), r);
  }
}
