package io.github.josepanz.guardian.core.credverify;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.codec.B64u;
import io.github.josepanz.guardian.core.gak.Gak1;
import io.github.josepanz.guardian.core.gak.ParsedApiKey;
import io.github.josepanz.guardian.core.grs.Grs1;
import io.github.josepanz.guardian.core.grs.Grs1Request;
import io.github.josepanz.guardian.core.grs.Grs1Verifier;
import io.github.josepanz.guardian.core.pipeline.Credential;
import io.github.josepanz.guardian.core.pipeline.CredentialRequest;
import io.github.josepanz.guardian.core.pipeline.CredentialType;
import io.github.josepanz.guardian.core.pipeline.CredentialVerifier;
import io.github.josepanz.guardian.core.pipeline.VerifiedCredential;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Verificador de credenciales delegado en el auth-server (strategy de {@link CredentialVerifier}):
 * api_key GAK-1, {@code Authorization: Basic} con secreto {@code gcs1_} y request firmado GRS-1. Es
 * el modo por defecto de los adapters. El pedido se valida con las mismas reglas que el servidor
 * ({@link CredentialVerify#checkRequest}); una credencial sin forma de credencial es un rechazo sin
 * red. Para GRS-1 el RS arma el canonical con el cuerpo crudo y solo viaja su hash.
 */
public final class RemoteCredentialVerifier implements CredentialVerifier, Invalidatable {

  private final String type;
  private final RemoteCredentialClient client;
  private final String apiKeyPrefix;

  private RemoteCredentialVerifier(String type, RemoteCredentialClient client, String prefix) {
    if (client == null) {
      throw new GuardianException("INVALID_PARAMS", "client es obligatorio");
    }
    this.type = type;
    this.client = client;
    this.apiKeyPrefix = prefix;
  }

  /**
   * Verificador de API keys GAK-1.
   *
   * @param client cliente remoto compartido
   * @param prefix prefijo para pre-chequear formato y CRC sin red, o {@code null} para delegar todo
   * @return verificador
   */
  public static RemoteCredentialVerifier apiKey(RemoteCredentialClient client, String prefix) {
    return new RemoteCredentialVerifier(CredentialType.API_KEY, client, prefix);
  }

  /**
   * Verificador de {@code Authorization: Basic}.
   *
   * @param client cliente remoto compartido
   * @return verificador
   */
  public static RemoteCredentialVerifier basic(RemoteCredentialClient client) {
    return new RemoteCredentialVerifier(CredentialType.BASIC, client, null);
  }

  /**
   * Verificador de requests firmados GRS-1.
   *
   * @param client cliente remoto compartido
   * @return verificador
   */
  public static RemoteCredentialVerifier grs1(RemoteCredentialClient client) {
    return new RemoteCredentialVerifier(CredentialType.GRS1, client, null);
  }

  @Override
  public String type() {
    return type;
  }

  @Override
  public void invalidate(String tag) {
    client.invalidate(tag);
  }

  @Override
  public VerifiedCredential verify(Credential credential, long now) {
    String value = new String(credential.value(), StandardCharsets.UTF_8);
    Map<String, Object> body = fields(value, credential.request());
    VerifyRequest req;
    String ip = credential.request() == null ? null : credential.request().remoteAddress();
    try {
      if (ip != null) {
        body.put("client_ip", ip);
      }
      req = CredentialVerify.checkRequest(body);
    } catch (GuardianException e) {
      if (ip == null || !"BAD_CLIENT_IP".equals(e.getCode())) {
        throw e;
      }
      body.remove("client_ip"); // una IP que no es literal se omite
      req = CredentialVerify.checkRequest(body);
    }
    VerifyResult r = client.verify(req);
    Map<String, Object> attrs = new LinkedHashMap<String, Object>();
    attrs.put("sub", r.sub());
    attrs.put("client_id", r.clientId());
    attrs.put("tid", r.tenant());
    attrs.put("scopes", new ArrayList<String>(r.scopes()));
    if (r.kid() != null) {
      attrs.put("kid", r.kid());
    }
    if (r.profile() != null) {
      attrs.put("profile", r.profile());
    }
    attrs.put("exp", r.exp());
    return new VerifiedCredential(type, attrs);
  }

  private Map<String, Object> fields(String value, CredentialRequest request) {
    Map<String, Object> body = new LinkedHashMap<String, Object>();
    body.put("type", type);
    if (CredentialType.GRS1.equals(type)) {
      Grs1Verifier.Parsed p = Grs1Verifier.parseAuthorization(value);
      Grs1Request g =
          new Grs1Request(request.method(), request.target(), request.headers(), request.body());
      body.put("kid", p.kid());
      body.put("scheme", p.scheme().wire());
      body.put("canonical", Grs1.canonicalRequest(g, p.headerNames(), p.ts(), p.nonce()));
      body.put("signature", B64u.encode(p.signature()));
      return body;
    }
    if (CredentialType.API_KEY.equals(type) && apiKeyPrefix != null) {
      char[] key = value.toCharArray();
      try {
        ParsedApiKey parsed = Gak1.parse(key, apiKeyPrefix); // BAD_FORMAT, BAD_CRC, PREFIX_MISMATCH
        parsed.wipe();
      } finally {
        java.util.Arrays.fill(key, '\0');
      }
    }
    body.put("credential", value);
    return body;
  }
}
