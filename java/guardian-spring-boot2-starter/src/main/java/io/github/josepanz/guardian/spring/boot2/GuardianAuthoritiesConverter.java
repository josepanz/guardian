package io.github.josepanz.guardian.spring.boot2;

import io.github.josepanz.guardian.core.pipeline.Principal;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

/**
 * Convierte permisos y scopes del {@link Principal} en authorities: {@code PERM_recurso:acción} y
 * {@code SCOPE_dominio:acción}, para usar
 * {@code @PreAuthorize("hasAuthority('SCOPE_items:read')")}. Un comodín concedido ({@code items:*})
 * se emite tal cual; para que cubra {@code items:read} usar {@code @guardianAuthz}.
 */
public final class GuardianAuthoritiesConverter
    implements Converter<Principal, Collection<GrantedAuthority>> {

  @Override
  public Collection<GrantedAuthority> convert(Principal p) {
    List<GrantedAuthority> out = new ArrayList<GrantedAuthority>();
    for (String perm : p.permissions()) {
      out.add(new SimpleGrantedAuthority("PERM_" + perm));
    }
    for (String scope : p.scopes()) {
      out.add(new SimpleGrantedAuthority("SCOPE_" + scope));
    }
    return out;
  }
}
