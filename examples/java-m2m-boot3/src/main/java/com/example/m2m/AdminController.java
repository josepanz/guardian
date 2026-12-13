package com.example.m2m;

import io.github.josepanz.guardian.spring.boot3.RequireCaptcha;
import io.github.josepanz.guardian.spring.boot3.RequireStepUp;
import java.util.Collections;
import java.util.Map;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

/** Autorización fina: permisos con comodín, step-up (RFC 9470) y captcha. */
@RestController
public class AdminController {

  /** {@code @guardianAuthz} entiende comodines: un permiso {@code users:*} cubre {@code users:read}. */
  @GetMapping("/admin/users")
  @PreAuthorize("@guardianAuthz.hasPermission('users:read')")
  public Map<String, String> users() {
    return Collections.singletonMap("status", "ok");
  }

  /** Exige MFA reciente: 401 con WWW-Authenticate si el token no tiene acr 2 o es viejo. */
  @PostMapping("/admin/transfers")
  @RequireStepUp(acr = "urn:guardian:acr:2", maxAge = 300)
  @PreAuthorize("@guardianAuthz.hasPermission('transfers:create')")
  public Map<String, String> transfer() {
    return Collections.singletonMap("status", "created");
  }

  /** Solo se aplica si guardian.captcha.siteverify-url y guardian.captcha.secret están definidos. */
  @PostMapping("/contact")
  @RequireCaptcha(action = "contact")
  public Map<String, String> contact() {
    return Collections.singletonMap("status", "received");
  }
}
