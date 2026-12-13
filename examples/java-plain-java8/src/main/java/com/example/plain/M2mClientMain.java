package com.example.plain;

import io.github.josepanz.guardian.client.ApiKeyAuth;
import io.github.josepanz.guardian.client.AuthStrategy;
import io.github.josepanz.guardian.client.Grs1Auth;
import io.github.josepanz.guardian.client.GuardianHttpClient;
import io.github.josepanz.guardian.core.grs.Grs1Key;
import io.github.josepanz.guardian.core.http.HttpReply;
import io.github.josepanz.guardian.core.http.UrlConnectionTransport;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Collections;

/**
 * Cliente M2M de Java 8 con credencial propia: API key GAK-1 en un header o request firmado GRS-1
 * (Ed25519). Las dos llaman al servicio de RemoteServerMain. Los secretos salen del entorno.
 */
public final class M2mClientMain {

  public static void main(String[] args) {
    String target = env("TARGET_URL", "http://localhost:8083/exports");
    AuthStrategy auth;
    if (System.getenv("GUARDIAN_API_KEY") != null) {
      auth = new ApiKeyAuth(System.getenv("GUARDIAN_API_KEY").getBytes(StandardCharsets.UTF_8));
    } else {
      // Firma GRS-1: el kid y la clave pública los registró el operador en el auth-server.
      byte[] seed = hex(required("GUARDIAN_GRS1_SEED_HEX")); // semilla Ed25519 de 32 bytes
      auth = new Grs1Auth(required("GUARDIAN_GRS1_KID"), Grs1Key.ed25519Seed(seed));
    }
    GuardianHttpClient http =
        new GuardianHttpClient(new UrlConnectionTransport(5000, 5000, 1 << 20, true), auth);
    HttpReply r = http.send("GET", URI.create(target), Collections.<String, String>emptyMap(), null);
    System.out.println("HTTP " + r.status() + " " + new String(r.body(), StandardCharsets.UTF_8));
  }

  private static byte[] hex(String s) {
    return io.github.josepanz.guardian.core.codec.Hex.decode(s);
  }

  private static String required(String name) {
    String v = System.getenv(name);
    if (v == null || v.isEmpty()) {
      throw new IllegalStateException("Definí " + name);
    }
    return v;
  }

  private static String env(String name, String fallback) {
    String v = System.getenv(name);
    return v == null || v.isEmpty() ? fallback : v;
  }

  private M2mClientMain() {}
}
