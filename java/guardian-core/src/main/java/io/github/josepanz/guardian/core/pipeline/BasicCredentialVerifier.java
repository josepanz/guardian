package io.github.josepanz.guardian.core.pipeline;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.crypto.Bytes;
import io.github.josepanz.guardian.core.gak.Gak1;
import io.github.josepanz.guardian.core.gkd.Keyring;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Verificador de {@code Authorization: Basic base64(client_id:gcs1_...)}. El lookup guardado es un
 * HMAC con clave (Gak1 modo importado), comparado en tiempo constante. Anti-enumeración: si el
 * cliente no existe se calcula igual el HMAC contra un señuelo y se responde el mismo {@code
 * INVALID_CREDENTIALS} que ante un secreto equivocado.
 */
public final class BasicCredentialVerifier implements CredentialVerifier {

  private static final Pattern SECRET = Pattern.compile("gcs1_[A-Za-z0-9_-]{43}");
  private static final int MAX_ID = 128;

  private final Keyring keyring;
  private final ClientSecretRegistry registry;

  /**
   * Crea el verificador.
   *
   * @param keyring master keys (versiones {@code active} o {@code verify-only})
   * @param registry registro de secretos
   */
  public BasicCredentialVerifier(Keyring keyring, ClientSecretRegistry registry) {
    if (keyring == null || registry == null) {
      throw new GuardianException("INVALID_PARAMS", "keyring y registry son obligatorios");
    }
    this.keyring = keyring;
    this.registry = registry;
  }

  @Override
  public String type() {
    return CredentialType.BASIC;
  }

  @Override
  public VerifiedCredential verify(Credential credential, long now) {
    byte[] raw = credential.value();
    byte[] decoded = null;
    char[] secret = null;
    ClientSecretRecord rec = null;
    byte[] stored = null;
    try {
      try {
        decoded = Base64.getDecoder().decode(raw);
      } catch (IllegalArgumentException e) {
        throw new GuardianException("INVALID_CREDENTIALS");
      }
      int colon = indexOf(decoded, (byte) ':');
      if (colon <= 0 || colon > MAX_ID) {
        throw new GuardianException("INVALID_CREDENTIALS");
      }
      String clientId = new String(decoded, 0, colon, StandardCharsets.UTF_8);
      secret =
          new String(decoded, colon + 1, decoded.length - colon - 1, StandardCharsets.UTF_8)
              .toCharArray();
      if (!SECRET.matcher(java.nio.CharBuffer.wrap(secret)).matches()) {
        throw new GuardianException("INVALID_CREDENTIALS");
      }
      rec = registry.find(clientId);
      long version = rec == null ? keyring.validationVersions().get(0) : rec.masterKeyVersion();
      stored = rec == null ? new byte[32] : rec.lookup();
      boolean match = Gak1.verifyImported(keyring, version, secret, stored);
      boolean live =
          rec != null
              && "active".equals(rec.status())
              && (rec.expiresAt() == null || now < rec.expiresAt());
      if (!match || !live) {
        throw new GuardianException("INVALID_CREDENTIALS");
      }
      Map<String, Object> attrs = new LinkedHashMap<String, Object>();
      attrs.put("sub", rec.clientId());
      attrs.put("client_id", rec.clientId());
      attrs.put("tid", rec.tenantId());
      attrs.put("scopes", new java.util.ArrayList<String>(new LinkedHashSet<String>(rec.scopes())));
      return new VerifiedCredential(CredentialType.BASIC, attrs);
    } finally {
      Bytes.wipe(raw);
      Bytes.wipe(decoded);
      Bytes.wipe(secret);
      Bytes.wipe(stored);
      if (rec != null) {
        rec.wipe();
      }
    }
  }

  private static int indexOf(byte[] a, byte b) {
    for (int i = 0; i < a.length; i++) {
      if (a[i] == b) {
        return i;
      }
    }
    return -1;
  }
}
