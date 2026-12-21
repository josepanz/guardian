package example.resourceserver;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.Jwt;

class AudienceValidatorTest {
  private final AudienceValidator validator = new AudienceValidator("https://api.example.com");

  private static Jwt jwt(List<String> audience) {
    Jwt.Builder builder = Jwt.withTokenValue("t").header("alg", "ES256").subject("u")
        .issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(60));
    if (audience != null) {
      builder.audience(audience);
    }
    return builder.build();
  }

  @Test
  void aceptaSoloUnTokenEmitidoParaEsteRecurso() {
    assertFalse(validator.validate(jwt(List.of("https://api.example.com"))).hasErrors());
    assertFalse(validator.validate(jwt(List.of("https://otra.example.com", "https://api.example.com"))).hasErrors());
    assertTrue(validator.validate(jwt(List.of("https://otra.example.com"))).hasErrors());
    assertTrue(validator.validate(jwt(null)).hasErrors());
  }

  @Test
  void elComodinCubreElRecursoPeroNoOtroRecursoNiUnPrefijoParecido() {
    assertTrue(Permissions.covers("orders:*", "orders:read"));
    assertTrue(Permissions.covers("orders:read", "orders:read"));
    assertFalse(Permissions.covers("orders:*", "ordersx:read"));
    assertFalse(Permissions.covers("orders:read", "orders:refund"));
  }
}
