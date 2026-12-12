package io.github.josepanz.guardian.core.pipeline;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.gak.ApiKeyRecord;
import io.github.josepanz.guardian.core.gak.ApiKeyValidator;
import io.github.josepanz.guardian.core.gak.Gak1;
import io.github.josepanz.guardian.core.gak.ParsedApiKey;
import io.github.josepanz.guardian.core.gkd.Keyring;
import io.github.josepanz.guardian.core.status.CredentialStatus;
import io.github.josepanz.guardian.core.status.CredentialStatusClient;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Verificador de API keys GAK-1 (chain of responsibility de {@link ApiKeyValidator}). El formato,
 * el CRC y el prefijo se validan localmente; el estado, la generación y la gracia vienen de {@code
 * credentials/status} (caché de 60 s como máximo, sin stale-if-error). El secreto se recalcula en
 * modo derivado, así que el validador necesita el {@link Keyring} (versiones {@code active} o
 * {@code verify-only}) y el {@code tenant} con el que se derivó. Sin Keyring no se puede comprobar
 * el secreto y por eso el verificador exige uno: una key no se acepta solo por su estado.
 */
public final class ApiKeyCredentialVerifier implements CredentialVerifier {

  private final Keyring keyring;
  private final String prefix;
  private final String env;
  private final String tenant;
  private final CredentialStatusClient status;

  /**
   * Crea el verificador.
   *
   * @param keyring master keys para recalcular el secreto
   * @param prefix prefijo configurado
   * @param env entorno de este despliegue o {@code null}
   * @param tenant tenant con el que se derivaron las keys
   * @param status cliente de estado de credenciales
   */
  public ApiKeyCredentialVerifier(
      Keyring keyring, String prefix, String env, String tenant, CredentialStatusClient status) {
    if (keyring == null || tenant == null || status == null) {
      throw new GuardianException("INVALID_PARAMS", "keyring, tenant y status son obligatorios");
    }
    this.keyring = keyring;
    this.prefix = prefix;
    this.env = env;
    this.tenant = tenant;
    this.status = status;
  }

  @Override
  public String type() {
    return CredentialType.API_KEY;
  }

  @Override
  public VerifiedCredential verify(Credential credential, long now) {
    byte[] raw = credential.value();
    char[] key = new String(raw, StandardCharsets.UTF_8).toCharArray();
    java.util.Arrays.fill(raw, (byte) 0);
    try {
      ParsedApiKey parsed = Gak1.parse(key, prefix);
      final String kidEnv = parsed.env();
      final String kid = parsed.kid();
      parsed.wipe();
      CredentialStatus st = status.status(kid);
      GuardianException last = new GuardianException("KID_NOT_FOUND");
      // La versión de la master key no viaja en el estado: se prueban las que validan.
      for (Long version : keyring.validationVersions()) {
        final CredentialStatus current = st;
        ApiKeyValidator validator =
            new ApiKeyValidator(
                keyring,
                prefix,
                env,
                new ApiKeyValidator.Registry() {
                  @Override
                  public ApiKeyRecord find(String k) {
                    return current == null ? null : toRecord(current, kid, kidEnv, version, tenant);
                  }
                });
        try {
          ApiKeyValidator.ApiKeyValidation ok = validator.validate(key, now);
          Map<String, Object> attrs = new LinkedHashMap<String, Object>();
          attrs.put("sub", ok.record().client());
          attrs.put("client_id", ok.record().client());
          attrs.put("tid", tenant);
          attrs.put("scopes", new java.util.ArrayList<String>(st.scopes()));
          return new VerifiedCredential(CredentialType.API_KEY, attrs);
        } catch (GuardianException e) {
          last = e;
          if (!"INVALID_SECRET".equals(e.getCode())) {
            throw e;
          }
        }
      }
      throw last;
    } finally {
      java.util.Arrays.fill(key, '\0');
    }
  }

  private static ApiKeyRecord toRecord(
      CredentialStatus s, String kid, String env, long version, String tenant) {
    return new ApiKeyRecord(
        kid,
        env,
        version,
        tenant,
        s.clientId(),
        s.generation() == null ? 1L : s.generation(),
        s.status(),
        s.expiresAt(),
        s.graceUntil());
  }
}
