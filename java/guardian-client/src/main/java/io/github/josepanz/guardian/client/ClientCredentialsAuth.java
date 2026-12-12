package io.github.josepanz.guardian.client;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.crypto.Bytes;
import io.github.josepanz.guardian.core.http.HttpReply;
import io.github.josepanz.guardian.core.http.HttpTransport;
import io.github.josepanz.guardian.core.json.Json;
import java.io.UnsupportedEncodingException;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Estrategia {@code clientCredentials}: obtiene un token en {@code /oauth2/token} (grant {@code
 * client_credentials}, autenticación {@code client_secret_basic}), lo cachea y lo renueva antes de
 * que venza ({@code refreshSkew}). La renovación es single-flight: con muchos hilos concurrentes y
 * el token vencido se hace UNA sola llamada al endpoint y el resto espera su resultado. Un fallo no
 * se cachea.
 */
public final class ClientCredentialsAuth implements AuthStrategy {

  private static final class Token {
    private final String value;
    private final long refreshAtMillis;

    Token(String value, long refreshAtMillis) {
      this.value = value;
      this.refreshAtMillis = refreshAtMillis;
    }
  }

  private final HttpTransport transport;
  private final URI tokenEndpoint;
  private final String clientId;
  private final byte[] secret;
  private final String scope;
  private final Clock clock;
  private final long refreshSkewMillis;
  private final Object lock = new Object();
  private volatile Token token;

  /**
   * Crea la estrategia.
   *
   * @param transport transporte HTTP
   * @param tokenEndpoint URL de {@code /oauth2/token}
   * @param clientId id del cliente
   * @param secret secreto del cliente (se copia)
   * @param scope scopes separados por espacio, o {@code null}
   * @param clock reloj
   * @param refreshSkewSeconds segundos antes del vencimiento en que se renueva
   */
  public ClientCredentialsAuth(
      HttpTransport transport,
      URI tokenEndpoint,
      String clientId,
      byte[] secret,
      String scope,
      Clock clock,
      long refreshSkewSeconds) {
    this.transport = transport;
    this.tokenEndpoint = tokenEndpoint;
    this.clientId = clientId;
    this.secret = secret.clone();
    this.scope = scope;
    this.clock = clock;
    this.refreshSkewMillis = refreshSkewSeconds * 1000L;
  }

  @Override
  public void apply(OutboundRequest request) {
    request.headers().put("Authorization", "Bearer " + accessToken());
  }

  /**
   * Token vigente, renovándolo si hace falta.
   *
   * @return access token
   */
  public String accessToken() {
    Token t = token;
    if (t != null && clock.millis() < t.refreshAtMillis) {
      return t.value;
    }
    synchronized (lock) {
      t = token;
      if (t != null && clock.millis() < t.refreshAtMillis) {
        return t.value; // otro hilo ya renovó mientras esperábamos
      }
      t = fetch();
      token = t;
      return t.value;
    }
  }

  @Override
  public void invalidate() {
    token = null;
  }

  @Override
  public boolean refreshable() {
    return true;
  }

  private Token fetch() {
    byte[] basic = null;
    try {
      byte[] id = enc(clientId).getBytes(StandardCharsets.UTF_8);
      byte[] sec = enc(new String(secret, StandardCharsets.UTF_8)).getBytes(StandardCharsets.UTF_8);
      basic = Bytes.concat(id, new byte[] {':'}, sec);
      Bytes.wipe(sec);
      Map<String, String> headers = new LinkedHashMap<String, String>();
      headers.put("Authorization", "Basic " + Base64.getEncoder().encodeToString(basic));
      headers.put("Content-Type", "application/x-www-form-urlencoded");
      headers.put("Accept", "application/json");
      String body = "grant_type=client_credentials" + (scope == null ? "" : "&scope=" + enc(scope));
      HttpReply r =
          transport.execute(
              "POST", tokenEndpoint, headers, body.getBytes(StandardCharsets.US_ASCII));
      if (r.status() != 200) {
        throw new GuardianException("TOKEN_REQUEST_FAILED", "HTTP " + r.status());
      }
      Map<String, Object> json = Json.parseObject(new String(r.body(), StandardCharsets.UTF_8));
      Object at = json.get("access_token");
      Object type = json.get("token_type");
      Object ttl = json.get("expires_in");
      if (!(at instanceof String)
          || !(type instanceof String)
          || !"bearer".equals(((String) type).toLowerCase(Locale.ROOT))
          || !(ttl instanceof Long)) {
        throw new GuardianException("TOKEN_REQUEST_FAILED", "respuesta inválida");
      }
      long lifetime = ((Long) ttl) * 1000L;
      long refreshIn = Math.max(0L, lifetime - Math.min(refreshSkewMillis, lifetime / 2));
      return new Token((String) at, clock.millis() + refreshIn);
    } finally {
      Bytes.wipe(basic);
    }
  }

  private static String enc(String s) {
    try {
      return URLEncoder.encode(s, "UTF-8");
    } catch (UnsupportedEncodingException e) {
      throw new IllegalStateException(e);
    }
  }

  @Override
  public String toString() {
    return "ClientCredentialsAuth[client=" + clientId + ", secret=***]";
  }
}
