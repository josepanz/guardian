package io.github.josepanz.guardian.spring.boot3.app;

import io.github.josepanz.guardian.spring.boot3.GuardianAllowedClients;
import io.github.josepanz.guardian.spring.boot3.RequireCaptcha;
import io.github.josepanz.guardian.spring.boot3.RequireStepUp;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

/** Aplicación de prueba: un endpoint por cada mecanismo de autorización del starter. */
@SpringBootApplication
public class TestApp {

  @RestController
  public static class Ctl {
    @GetMapping("/items")
    @PreAuthorize("hasAuthority('SCOPE_items:read')")
    public String items(Authentication a) {
      return "items:" + a.getName();
    }

    @GetMapping("/orders")
    @PreAuthorize("@guardianAuthz.hasScope('orders:read')")
    public String orders() {
      return "orders";
    }

    @GetMapping("/users")
    @PreAuthorize("hasAuthority('PERM_users:read')")
    public String users() {
      return "users";
    }

    @GetMapping("/admin")
    @RequireStepUp(acr = "urn:guardian:acr:2")
    @PreAuthorize("hasAuthority('PERM_users:read')")
    public String admin() {
      return "admin";
    }

    @GetMapping("/svc")
    @GuardianAllowedClients("svc-a")
    @PreAuthorize("isAuthenticated()")
    public String svc() {
      return "svc";
    }

    @GetMapping("/open")
    public String open() {
      return "open";
    }

    @PostMapping("/login")
    @RequireCaptcha(action = "login")
    @PreAuthorize("isAuthenticated()")
    public String login() {
      return "logged";
    }
  }
}
