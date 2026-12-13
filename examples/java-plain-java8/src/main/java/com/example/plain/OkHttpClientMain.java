package com.example.plain;

import io.github.josepanz.guardian.client.ClientCredentialsAuth;
import io.github.josepanz.guardian.client.GuardianOkHttpInterceptor;
import io.github.josepanz.guardian.core.http.UrlConnectionTransport;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;

/**
 * Si tu aplicación ya usa OkHttp: el interceptor aplica la estrategia a cada request y, ante un 401
 * con estrategia renovable, invalida y reintenta una vez.
 */
public final class OkHttpClientMain {

  public static void main(String[] args) throws IOException {
    ClientCredentialsAuth auth =
        new ClientCredentialsAuth(
            new UrlConnectionTransport(5000, 5000, 1 << 20, false),
            URI.create("https://auth.example.com/oauth2/token"),
            "billing",
            System.getenv("GUARDIAN_CLIENT_SECRET").getBytes(StandardCharsets.UTF_8),
            "items:read",
            Clock.systemUTC(),
            30);
    OkHttpClient http = new OkHttpClient.Builder().addInterceptor(new GuardianOkHttpInterceptor(auth)).build();
    try (Response r = http.newCall(new Request.Builder().url("https://api.example.com/items").build()).execute()) {
      System.out.println("HTTP " + r.code());
    }
  }

  private OkHttpClientMain() {}
}
