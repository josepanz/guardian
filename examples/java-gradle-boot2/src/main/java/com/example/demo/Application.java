package com.example.demo;

import io.github.josepanz.guardian.core.pipeline.Principal;
import io.github.josepanz.guardian.spring.boot2.RequireStepUp;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/** Servicio de ejemplo protegido por guardian: JWT del auth-server, API key GAK-1, scopes y step-up. */
@SpringBootApplication
public class Application {

  public static void main(String[] args) {
    SpringApplication.run(Application.class, args);
  }

  @RestController
  public static class DemoController {

    /** Requiere el scope items:read en el token. */
    @GetMapping("/items")
    @PreAuthorize("hasAuthority('SCOPE_items:read')")
    public Map<String, Object> items(Authentication auth) {
      Map<String, Object> out = new LinkedHashMap<String, Object>();
      out.put("subject", auth.getName());
      out.put("items", new String[] {"a", "b"});
      return out;
    }

    /** API key GAK-1 (header x-api-key) con el scope exports:read, verificada en el auth-server. */
    @GetMapping("/exports")
    @PreAuthorize("hasAuthority('SCOPE_exports:read')")
    public Map<String, Object> exports(Authentication auth) {
      Principal p = (Principal) auth.getPrincipal();
      Map<String, Object> out = new LinkedHashMap<String, Object>();
      out.put("client", p.clientId());
      out.put("tenant", p.tenantId());
      out.put("exports", new String[] {"daily", "monthly"});
      return out;
    }

    /** Cualquier credencial válida; muestra el principal resuelto. */
    @GetMapping("/me")
    public Map<String, Object> me(Authentication auth) {
      Principal p = (Principal) auth.getPrincipal();
      Map<String, Object> out = new LinkedHashMap<String, Object>();
      out.put("subject", p.subject());
      out.put("tenant", p.tenantId());
      out.put("scopes", p.scopes());
      out.put("permissions", p.permissions());
      return out;
    }

    /** Operación sensible: exige MFA reciente (401 RFC 9470 si el token no alcanza). */
    @GetMapping("/transfers")
    @RequireStepUp(acr = "urn:guardian:acr:2", maxAge = 300)
    @PreAuthorize("hasAuthority('PERM_transfers:create')")
    public Map<String, String> transfers() {
      return java.util.Collections.singletonMap("status", "ok");
    }
  }
}
