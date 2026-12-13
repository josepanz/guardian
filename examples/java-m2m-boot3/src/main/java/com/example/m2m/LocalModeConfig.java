package com.example.m2m;

import io.github.josepanz.guardian.core.grs.Grs1Key;
import io.github.josepanz.guardian.core.grs.MemoryNonceStore;
import io.github.josepanz.guardian.core.grs.NonceStore;
import io.github.josepanz.guardian.core.pipeline.Grs1Identity;
import io.github.josepanz.guardian.core.pipeline.Grs1KeyRegistry;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Modo local ({@code guardian.credentials.mode=local}): el servicio verifica las firmas GRS-1 sin
 * llamar al auth-server, así que aporta el registro de claves públicas y el store de nonces. Con
 * varios pods el {@link NonceStore} debe ser compartido (por ejemplo Redis {@code SET NX PX}).
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnProperty(prefix = "guardian.credentials", name = "mode", havingValue = "local")
public class LocalModeConfig {

  /** Tus claves públicas registradas por kid; acá, un mapa en memoria de ejemplo. */
  @Bean
  Grs1KeyRegistry grs1KeyRegistry() {
    final Map<String, Grs1Identity> byKid = new HashMap<String, Grs1Identity>();
    byte[] ed25519Public = new byte[32]; // la clave pública del cliente, de tu base de datos
    byKid.put(
        "billing-1",
        new Grs1Identity(
            Grs1Key.ed25519Public(ed25519Public),
            "billing",
            "acme",
            Collections.singleton("reports:read")));
    return new Grs1KeyRegistry() {
      @Override
      public Grs1Identity find(String kid) {
        return byKid.get(kid);
      }
    };
  }

  /** Solo desarrollo o un nodo: usa Redis u otro store compartido en producción. */
  @Bean
  NonceStore grs1NonceStore() {
    return new MemoryNonceStore();
  }
}
