package io.github.josepanz.guardian.spring.boot2;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.gkd.Keyring;
import io.github.josepanz.guardian.core.gkd.VersionState;
import io.github.josepanz.guardian.core.grs.MemoryNonceStore;
import io.github.josepanz.guardian.core.grs.NonceStore;
import io.github.josepanz.guardian.core.http.HttpTransport;
import io.github.josepanz.guardian.core.http.UrlConnectionTransport;
import io.github.josepanz.guardian.core.introspection.IntrospectionClient;
import io.github.josepanz.guardian.core.jwks.RemoteJwkSource;
import io.github.josepanz.guardian.core.pipeline.ApiKeyCredentialVerifier;
import io.github.josepanz.guardian.core.pipeline.BasicCredentialVerifier;
import io.github.josepanz.guardian.core.pipeline.BearerCredentialVerifier;
import io.github.josepanz.guardian.core.pipeline.ClientSecretRegistry;
import io.github.josepanz.guardian.core.pipeline.CredentialExtractor;
import io.github.josepanz.guardian.core.pipeline.CredentialPipeline;
import io.github.josepanz.guardian.core.pipeline.CredentialType;
import io.github.josepanz.guardian.core.pipeline.CredentialVerifier;
import io.github.josepanz.guardian.core.pipeline.DefaultPrincipalResolver;
import io.github.josepanz.guardian.core.pipeline.Extractors;
import io.github.josepanz.guardian.core.pipeline.Grs1CredentialVerifier;
import io.github.josepanz.guardian.core.pipeline.Grs1KeyRegistry;
import io.github.josepanz.guardian.core.pipeline.PrincipalResolver;
import io.github.josepanz.guardian.core.status.CredentialStatusClient;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.function.Supplier;
import java.util.logging.Logger;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Condition;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.context.annotation.Conditional;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.type.AnnotatedTypeMetadata;

/**
 * Autoconfiguración del pipeline de credenciales (extractor → verifier → resolver). Cada modo se
 * activa solo si está configurado; con {@code guardian.enabled=true} y ningún verificador el
 * arranque falla (fallo cerrado): un servicio "protegido" que no verifica nada es peor que uno que
 * no arranca. Los verificadores y extractores adicionales se registran como beans (OCP).
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnProperty(prefix = "guardian", name = "enabled", matchIfMissing = true)
@EnableConfigurationProperties(GuardianProperties.class)
public class GuardianAutoConfiguration {

  private static final Logger LOG = Logger.getLogger(GuardianAutoConfiguration.class.getName());

  /** Condición: hay master keys configuradas (enlace relajado, sirve con variables de entorno). */
  static final class MasterKeysConfigured implements Condition {
    @Override
    public boolean matches(ConditionContext ctx, AnnotatedTypeMetadata md) {
      return Binder.get(ctx.getEnvironment())
          .bind("guardian", GuardianProperties.class)
          .map(p -> !p.getMasterKeys().isEmpty())
          .orElse(false);
    }
  }

  @Bean
  @ConditionalOnMissingBean
  public HttpTransport guardianHttpTransport(GuardianProperties p) {
    return new UrlConnectionTransport(5000, 5000, 1 << 20, p.isAllowInsecureHttp());
  }

  @Bean
  @ConditionalOnMissingBean
  public PrincipalResolver guardianPrincipalResolver() {
    return new DefaultPrincipalResolver();
  }

  @Bean
  @ConditionalOnMissingBean
  public Clock guardianClock() {
    return Clock.systemUTC();
  }

  @Bean
  @Conditional(MasterKeysConfigured.class)
  @ConditionalOnMissingBean
  public Keyring guardianKeyring(GuardianProperties p) {
    Keyring.Builder b = Keyring.builder();
    for (GuardianProperties.MasterKey k : p.getMasterKeys()) {
      if (k.getRootBase64() == null) {
        throw new IllegalStateException("guardian.master-keys[].root-base64 es obligatorio");
      }
      b.add(
          k.getVersion(),
          Base64.getDecoder().decode(k.getRootBase64()),
          VersionState.parse(k.getState()));
    }
    return b.build();
  }

  @Bean
  @ConditionalOnProperty(prefix = "guardian.jwks", name = "uri")
  @ConditionalOnMissingBean
  public RemoteJwkSource guardianJwkSource(GuardianProperties p, HttpTransport t, Clock clock) {
    return new RemoteJwkSource(
        t,
        URI.create(p.getJwks().getUri()),
        Duration.ofSeconds(p.getJwks().getTtlSeconds()),
        Duration.ofSeconds(p.getJwks().getCooldownSeconds()),
        clock);
  }

  @Bean
  @ConditionalOnProperty(prefix = "guardian.introspection", name = "endpoint")
  @ConditionalOnMissingBean
  public IntrospectionClient guardianIntrospection(
      GuardianProperties p, HttpTransport t, Clock clock) {
    GuardianProperties.Introspection i = p.getIntrospection();
    return new IntrospectionClient(
        t,
        URI.create(i.getEndpoint()),
        basicHeader(i.getClientId(), i.getClientSecret()),
        Duration.ofSeconds(i.getCacheSeconds()),
        clock);
  }

  @Bean
  public CredentialVerifier guardianBearerVerifier(
      GuardianProperties p,
      ObjectProvider<RemoteJwkSource> jwks,
      ObjectProvider<IntrospectionClient> introspection) {
    if (jwks.getIfAvailable() == null && introspection.getIfAvailable() == null) {
      return NoBearer.INSTANCE;
    }
    return new BearerCredentialVerifier(
        jwks.getIfAvailable(),
        p.getIssuer(),
        p.getAudience(),
        p.getLeewaySeconds(),
        introspection.getIfAvailable());
  }

  @Bean
  @ConditionalOnProperty(prefix = "guardian.api-key", name = "enabled", havingValue = "true")
  public CredentialVerifier guardianApiKeyVerifier(
      GuardianProperties p, ObjectProvider<Keyring> keyring, HttpTransport t, Clock clock) {
    GuardianProperties.ApiKey a = p.getApiKey();
    if (keyring.getIfAvailable() == null || a.getTenant() == null || a.getStatusUrl() == null) {
      throw new IllegalStateException(
          "guardian.api-key.enabled exige master-keys, tenant y status-url (fallo cerrado)");
    }
    CredentialStatusClient status =
        new CredentialStatusClient(
            t,
            URI.create(a.getStatusUrl()),
            basicHeader(a.getValidatorClientId(), a.getValidatorClientSecret()),
            Duration.ofSeconds(a.getCacheSeconds()),
            clock);
    return new ApiKeyCredentialVerifier(
        keyring.getIfAvailable(), a.getPrefix(), a.getEnv(), a.getTenant(), status);
  }

  @Bean
  public CredentialVerifier guardianBasicVerifier(
      ObjectProvider<Keyring> keyring, ObjectProvider<ClientSecretRegistry> registry) {
    if (keyring.getIfAvailable() == null || registry.getIfAvailable() == null) {
      return NoBearer.INSTANCE; // sin Keyring y registro no hay modo basic
    }
    return new BasicCredentialVerifier(keyring.getIfAvailable(), registry.getIfAvailable());
  }

  @Bean
  @ConditionalOnProperty(prefix = "guardian.grs1", name = "enabled", havingValue = "true")
  public CredentialVerifier guardianGrs1Verifier(
      GuardianProperties p,
      ObjectProvider<Grs1KeyRegistry> registry,
      ObjectProvider<NonceStore> nonces) {
    NonceStore store = nonces.getIfAvailable();
    if (store == null && p.getGrs1().isMemoryNonceStore()) {
      LOG.warning("guardian.grs1: store de nonces en memoria; no apto para varios nodos");
      store = new MemoryNonceStore();
    }
    if (registry.getIfAvailable() == null || store == null) {
      throw new IllegalStateException(
          "guardian.grs1.enabled exige un bean Grs1KeyRegistry y un NonceStore (fallo cerrado)");
    }
    return new Grs1CredentialVerifier(
        registry.getIfAvailable(), p.getGrs1().getSkewSeconds(), store);
  }

  @Bean
  @ConditionalOnMissingBean
  public CredentialPipeline guardianPipeline(
      GuardianProperties p,
      List<CredentialVerifier> all,
      ObjectProvider<List<CredentialExtractor>> custom,
      PrincipalResolver resolver) {
    List<CredentialVerifier> verifiers = new ArrayList<CredentialVerifier>();
    List<CredentialExtractor> extractors = new ArrayList<CredentialExtractor>();
    for (CredentialVerifier v : all) {
      if (v == NoBearer.INSTANCE) {
        continue;
      }
      verifiers.add(v);
      if (CredentialType.BEARER.equals(v.type())) {
        extractors.add(Extractors.bearer());
      } else if (CredentialType.BASIC.equals(v.type())) {
        extractors.add(Extractors.basic());
      } else if (CredentialType.API_KEY.equals(v.type())) {
        extractors.add(Extractors.apiKey(p.getApiKey().getHeader()));
      } else if (CredentialType.GRS1.equals(v.type())) {
        extractors.add(Extractors.grs1());
      }
    }
    List<CredentialExtractor> extra = custom.getIfAvailable();
    if (extra != null) {
      extractors.addAll(extra);
    }
    if (verifiers.isEmpty()) {
      throw new IllegalStateException(
          "guardian está habilitado pero no hay ningún modo configurado (jwks, introspection,"
              + " api-key, basic o grs1). Fallo cerrado: configurá uno o poné guardian.enabled=false");
    }
    LOG.info("guardian: modos de credencial activos = " + types(verifiers));
    return new CredentialPipeline(extractors, verifiers, resolver);
  }

  private static List<String> types(List<CredentialVerifier> vs) {
    List<String> out = new ArrayList<String>();
    for (CredentialVerifier v : vs) {
      out.add(v.type());
    }
    return out;
  }

  /** Authorization Basic del cliente; el secreto se convierte a bytes y se borra tras usarlo. */
  static Supplier<String> basicHeader(final String id, final String secret) {
    if (id == null || secret == null) {
      throw new IllegalStateException("falta client-id o client-secret del cliente confidencial");
    }
    return new Supplier<String>() {
      @Override
      public String get() {
        byte[] raw = (id + ":" + secret).getBytes(StandardCharsets.UTF_8);
        try {
          return "Basic " + Base64.getEncoder().encodeToString(raw);
        } finally {
          java.util.Arrays.fill(raw, (byte) 0);
        }
      }
    };
  }

  /** Marcador de "modo no configurado": evita beans nulos y se descarta al armar el pipeline. */
  static final class NoBearer implements CredentialVerifier {
    static final NoBearer INSTANCE = new NoBearer();

    @Override
    public String type() {
      return "noop";
    }

    @Override
    public io.github.josepanz.guardian.core.pipeline.VerifiedCredential verify(
        io.github.josepanz.guardian.core.pipeline.Credential c, long now) {
      throw new GuardianException("UNSUPPORTED_CREDENTIAL");
    }
  }
}
