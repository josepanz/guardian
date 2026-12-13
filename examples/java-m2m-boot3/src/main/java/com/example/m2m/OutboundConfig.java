package com.example.m2m;

import io.github.josepanz.guardian.client.AuthStrategy;
import io.github.josepanz.guardian.client.ClientCredentialsAuth;
import io.github.josepanz.guardian.client.Grs1Auth;
import io.github.josepanz.guardian.client.GuardianHttpClient;
import io.github.josepanz.guardian.core.codec.Hex;
import io.github.josepanz.guardian.core.grs.Grs1Key;
import io.github.josepanz.guardian.core.http.HttpTransport;
import io.github.josepanz.guardian.core.http.UrlConnectionTransport;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/** Lado consumidor: una estrategia de autenticación y un cliente HTTP que la aplica. */
@Configuration(proxyBeanMethods = false)
public class OutboundConfig {

  @Bean
  HttpTransport m2mTransport(@Value("${guardian.allow-insecure-http:false}") boolean insecure) {
    return new UrlConnectionTransport(5000, 5000, 1 << 20, insecure);
  }

  /**
   * Con {@code m2m.grs1.kid} firma cada request con GRS-1 (Ed25519); si no, pide un token con
   * client credentials, lo cachea y lo renueva 30 s antes de que venza.
   */
  @Bean
  AuthStrategy m2mAuth(HttpTransport transport, M2mProperties p) {
    if (p.getGrs1().getKid() != null && !p.getGrs1().getKid().isEmpty()) {
      Grs1Key key = Grs1Key.ed25519Seed(Hex.decode(p.getGrs1().getSeedHex()));
      return new Grs1Auth(p.getGrs1().getKid(), key);
    }
    return new ClientCredentialsAuth(
        transport,
        URI.create(p.getTokenUrl()),
        p.getClientId(),
        p.getClientSecret().getBytes(StandardCharsets.UTF_8),
        p.getScope(),
        Clock.systemUTC(),
        30);
  }

  @Bean
  GuardianHttpClient inventoryClient(HttpTransport transport, AuthStrategy m2mAuth) {
    return new GuardianHttpClient(transport, m2mAuth);
  }
}
