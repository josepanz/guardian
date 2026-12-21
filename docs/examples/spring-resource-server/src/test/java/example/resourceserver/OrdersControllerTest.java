package example.resourceserver;

import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

/** El JwtDecoder va mockeado: se prueba la autorización por permisos, no la criptografía ni la red. */
@SpringBootTest
@AutoConfigureMockMvc
class OrdersControllerTest {
  @Autowired MockMvc mvc;
  @MockitoBean JwtDecoder decoder;

  @BeforeEach
  void rejectUnknownTokens() {
    when(decoder.decode(anyString())).thenThrow(new BadJwtException("token desconocido"));
  }

  private void token(String value, List<String> permissions) {
    Jwt jwt = Jwt.withTokenValue(value)
        .header("alg", "ES256")
        .header("typ", "at+jwt")
        .issuer("https://auth.example.com")
        .audience(List.of("https://api.example.com"))
        .subject("user-1")
        .issuedAt(Instant.now())
        .expiresAt(Instant.now().plusSeconds(300))
        .claim("permissions", permissions)
        .build();
    doReturn(jwt).when(decoder).decode(value);
  }

  @Test
  void sinTokenResponde401() throws Exception {
    mvc.perform(get("/orders")).andExpect(status().isUnauthorized());
  }

  @Test
  void conTokenInvalidoResponde401() throws Exception {
    mvc.perform(get("/orders").header("Authorization", "Bearer basura")).andExpect(status().isUnauthorized());
  }

  @Test
  void conElPermisoResponde200() throws Exception {
    token("ok", List.of("orders:read"));
    mvc.perform(get("/orders").header("Authorization", "Bearer ok"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.subject").value("user-1"));
  }

  @Test
  void elComodinDelRecursoCubreElPermiso() throws Exception {
    token("wild", List.of("orders:*"));
    mvc.perform(get("/orders").header("Authorization", "Bearer wild")).andExpect(status().isOk());
    mvc.perform(post("/orders/refund").header("Authorization", "Bearer wild")).andExpect(status().isNoContent());
  }

  @Test
  void sinElPermisoResponde403() throws Exception {
    token("lector", List.of("orders:read"));
    mvc.perform(post("/orders/refund").header("Authorization", "Bearer lector")).andExpect(status().isForbidden());
    token("otro", List.of("billing:read", "ordersx:read"));
    mvc.perform(get("/orders").header("Authorization", "Bearer otro")).andExpect(status().isForbidden());
  }

  @Test
  void sinElClaimPermissionsResponde403() throws Exception {
    Jwt jwt = Jwt.withTokenValue("sin-claim")
        .header("alg", "ES256")
        .subject("user-1")
        .issuedAt(Instant.now())
        .expiresAt(Instant.now().plusSeconds(300))
        .build();
    doReturn(jwt).when(decoder).decode("sin-claim");
    mvc.perform(get("/orders").header("Authorization", "Bearer sin-claim")).andExpect(status().isForbidden());
  }
}
