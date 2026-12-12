package io.github.josepanz.guardian.core.pipeline;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.grs.Grs1Request;
import io.github.josepanz.guardian.core.grs.Grs1Verifier;
import io.github.josepanz.guardian.core.grs.NonceStore;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Verificador de requests firmados GRS-1 (adapter sobre {@link Grs1Verifier}). El orden normativo
 * lo cumple el core: primero la firma y recién después se consume el nonce; sin store de nonces
 * responde {@code STORE_UNAVAILABLE} (503). El algoritmo sale de la clave registrada.
 */
public final class Grs1CredentialVerifier implements CredentialVerifier {

  private static final Pattern KID = Pattern.compile("[ ,]kid=([A-Za-z0-9._~-]{1,64})(?:,|$)");

  private final Grs1KeyRegistry registry;
  private final long skewSeconds;
  private final NonceStore nonces;

  /**
   * Crea el verificador.
   *
   * @param registry claves registradas
   * @param skewSeconds tolerancia de reloj (default recomendado 300)
   * @param nonces store anti-replay (obligatorio)
   */
  public Grs1CredentialVerifier(Grs1KeyRegistry registry, long skewSeconds, NonceStore nonces) {
    if (registry == null || nonces == null) {
      throw new GuardianException("INVALID_PARAMS", "registry y nonces son obligatorios");
    }
    this.registry = registry;
    this.skewSeconds = skewSeconds;
    this.nonces = nonces;
  }

  @Override
  public String type() {
    return CredentialType.GRS1;
  }

  @Override
  public VerifiedCredential verify(Credential credential, long now) {
    String authorization = new String(credential.value(), StandardCharsets.UTF_8);
    Matcher m = KID.matcher(authorization);
    if (!m.find()) {
      throw new GuardianException("BAD_AUTHORIZATION");
    }
    String kid = m.group(1);
    Grs1Identity id = registry.find(kid);
    if (id == null) {
      throw new GuardianException("UNKNOWN_KID");
    }
    CredentialRequest r = credential.request();
    Grs1Request req = new Grs1Request(r.method(), r.target(), r.headers(), r.body());
    new Grs1Verifier(Collections.singletonMap(kid, id.key()), skewSeconds, nonces)
        .verify(req, authorization, now);
    Map<String, Object> attrs = new LinkedHashMap<String, Object>();
    attrs.put("sub", id.clientId());
    attrs.put("client_id", id.clientId());
    attrs.put("tid", id.tenantId());
    attrs.put("scopes", new ArrayList<String>(id.scopes()));
    return new VerifiedCredential(CredentialType.GRS1, attrs);
  }
}
