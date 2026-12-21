package example.resourceserver;

import java.util.Map;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class OrdersController {

  @GetMapping("/orders")
  @PreAuthorize("@permissions.has(authentication, 'orders:read')")
  public Map<String, String> list(@AuthenticationPrincipal Jwt jwt) {
    return Map.of("subject", jwt.getSubject());
  }

  @PostMapping("/orders/refund")
  @PreAuthorize("@permissions.has(authentication, 'orders:refund')")
  public ResponseEntity<Void> refund() {
    return ResponseEntity.noContent().build();
  }
}
