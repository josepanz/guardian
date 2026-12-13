package com.example.m2m;

import io.github.josepanz.guardian.client.GuardianHttpClient;
import io.github.josepanz.guardian.core.http.HttpReply;
import io.github.josepanz.guardian.core.pipeline.Principal;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/** Lado servidor: acepta JWT, API key GAK-1, Basic o GRS-1 y llama al inventario con M2M. */
@RestController
public class ReportsController {

  private final GuardianHttpClient inventory;
  private final M2mProperties props;

  ReportsController(GuardianHttpClient inventory, M2mProperties props) {
    this.inventory = inventory;
    this.props = props;
  }

  /** Requiere el scope reports:read, venga de un JWT o de una API key / firma verificada. */
  @GetMapping("/reports")
  @PreAuthorize("hasAuthority('SCOPE_reports:read')")
  public Map<String, Object> reports(Authentication auth) {
    Principal caller = (Principal) auth.getPrincipal();
    HttpReply reply = inventory.get(URI.create(props.getInventoryUrl() + "/stock"));
    if (reply.status() != 200) {
      throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "inventario no disponible");
    }
    Map<String, Object> out = new LinkedHashMap<String, Object>();
    out.put("caller", caller.clientId() != null ? caller.clientId() : caller.subject());
    out.put("credential", caller.credentialType());
    out.put("stock", new String(reply.body(), StandardCharsets.UTF_8));
    return out;
  }
}
