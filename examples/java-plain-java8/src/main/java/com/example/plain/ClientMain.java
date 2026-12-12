package com.example.plain;

import io.github.josepanz.guardian.client.ClientCredentialsAuth;
import io.github.josepanz.guardian.client.GuardianHttpClient;
import io.github.josepanz.guardian.core.http.HttpReply;
import io.github.josepanz.guardian.core.http.UrlConnectionTransport;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;

/**
 * Java 8 plano: cliente que obtiene un token con client_credentials (caché y refresh automáticos) y
 * llama al servidor de ServerMain. El secreto sale del entorno, nunca del código.
 */
public final class ClientMain {

  public static void main(String[] args) {
    String secret = System.getenv("GUARDIAN_CLIENT_SECRET");
    if (secret == null) {
      System.err.println("Definí GUARDIAN_CLIENT_SECRET (y opcionalmente GUARDIAN_CLIENT_ID)");
      System.exit(2);
    }
    UrlConnectionTransport http = new UrlConnectionTransport(5000, 5000, 1 << 20, false);
    ClientCredentialsAuth auth =
        new ClientCredentialsAuth(
            http,
            URI.create(env("GUARDIAN_TOKEN_URL", "http://localhost:3000/oauth2/token")),
            env("GUARDIAN_CLIENT_ID", "example-client"),
            secret.getBytes(StandardCharsets.UTF_8),
            "items:read",
            Clock.systemUTC(),
            30);
    HttpReply r = new GuardianHttpClient(http, auth).get(URI.create(env("TARGET_URL", "http://localhost:8082/items")));
    System.out.println("HTTP " + r.status() + " " + new String(r.body(), StandardCharsets.UTF_8));
  }

  private static String env(String name, String fallback) {
    String v = System.getenv(name);
    return v == null || v.isEmpty() ? fallback : v;
  }

  private ClientMain() {}
}
