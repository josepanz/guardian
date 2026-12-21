package example.resourceserver;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.stereotype.Component;

/**
 * Permisos del claim `permissions` (llegan como authorities `PERM_<permiso>`). `orders:*` cubre
 * `orders:read` pero nunca `ordersx:read` ni otro recurso. Uso: `@PreAuthorize("@permissions.has(authentication, 'orders:read')")`.
 */
@Component("permissions")
public class Permissions {
  static final String PREFIX = "PERM_";

  public boolean has(Authentication authentication, String required) {
    if (authentication == null || !authentication.isAuthenticated()) {
      return false;
    }
    for (GrantedAuthority authority : authentication.getAuthorities()) {
      String value = authority.getAuthority();
      if (value != null && value.startsWith(PREFIX) && covers(value.substring(PREFIX.length()), required)) {
        return true;
      }
    }
    return false;
  }

  static boolean covers(String granted, String required) {
    return granted.equals(required)
        || (granted.endsWith(":*") && required.startsWith(granted.substring(0, granted.length() - 1)));
  }
}
