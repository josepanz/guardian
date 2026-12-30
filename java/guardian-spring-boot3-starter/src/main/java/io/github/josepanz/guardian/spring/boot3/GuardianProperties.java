package io.github.josepanz.guardian.spring.boot3;

import io.github.josepanz.guardian.core.mode.GuardianMode;
import java.util.ArrayList;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Propiedades {@code guardian.*}. Los secretos se leen como texto porque Spring los entrega así; el
 * starter los convierte a {@code byte[]} al construir los beans y no los vuelve a exponer.
 * Recomendado: cargarlos por variable de entorno o gestor de secretos, nunca en el repositorio.
 */
@ConfigurationProperties(prefix = "guardian")
public class GuardianProperties {

  /**
   * Interruptor general. Con {@code true} y nada configurado, el arranque falla (fallo cerrado).
   */
  private boolean enabled = true;

  /**
   * Modo de aplicación: {@code enforce} (default, el comportamiento de siempre), {@code shadow}
   * (verifica y registra, nunca rechaza) u {@code off} (no verifica ni expone principal). Los
   * guards de captcha y las reglas de email lo heredan salvo que fijen el suyo ({@code
   * guardian.captcha.mode}, {@code guardian.email-rules.mode}). Un valor inválido impide arrancar.
   */
  private String mode = "enforce";

  /** Emisor esperado ({@code iss}). Obligatorio con JWKS. */
  private String issuer;

  /** Audiencia esperada ({@code aud}). Obligatoria con JWKS. */
  private String audience;

  /** Tolerancia de reloj en segundos. */
  private long leewaySeconds = 0;

  /**
   * Perfil criptográfico del verificador de JWT: {@code classic} (ES256, por defecto), {@code
   * hybrid} (ES256 y ML-DSA-65) o {@code pq} (ML-DSA-65). Un token que no trae las firmas del
   * perfil se rechaza.
   */
  private String profile = "classic";

  /** Permite http hacia hosts no loopback (solo desarrollo). */
  private boolean allowInsecureHttp = false;

  /** Tope del cuerpo leído para firmas GRS-1. */
  private int maxBodyBytes = 1 << 20;

  private final Credentials credentials = new Credentials();
  private final Confirmation confirmation = new Confirmation();
  private final Jwks jwks = new Jwks();
  private final Introspection introspection = new Introspection();
  private final ApiKey apiKey = new ApiKey();
  private final Grs1 grs1 = new Grs1();
  private final Captcha captcha = new Captcha();
  private final Security security = new Security();
  private final EmailRules emailRules = new EmailRules();
  private List<MasterKey> masterKeys = new ArrayList<MasterKey>();

  /**
   * Verificación de credenciales de API Clients (api_key, basic y grs1). Por defecto es remota:
   * {@code POST /v1/credentials/verify} contra el auth-server (CREDENTIAL-VERIFY).
   */
  public static class Credentials {
    /**
     * {@code remote} (default): el auth-server verifica y el resource server no conoce secretos;
     * {@code local}: modo de baja latencia con master keys, registro de secretos y claves GRS-1
     * propias.
     */
    private String mode = "remote";

    /** URL de {@code /v1/credentials/verify}. Con modo remoto, sin ella no hay verificadores. */
    private String verifyUrl;

    /** API Client del resource server con scope {@code credentials:verify} (y {@code read}). */
    private String validatorClientId;

    /** Secreto del API Client del resource server. */
    private String validatorClientSecret;

    /** TTL máximo de la caché positiva (api_key y basic) en segundos; tope 60. */
    private long cacheSeconds = 60;

    private final Feed feed = new Feed();

    /** Feed de revocaciones que invalida la caché (SSE con polling de respaldo). */
    public static class Feed {
      /** Activa el feed. Exige {@code verify-url} (las URL se derivan de ella). */
      private boolean enabled = false;

      /** URL de polling; por defecto {@code .../v1/credentials/revocations}. */
      private String url;

      /** URL del push SSE; por defecto {@code .../revocations/stream}. */
      private String streamUrl;

      /** Si es {@code false}, solo polling. */
      private boolean streamEnabled = true;

      /** Intervalo del polling mientras el stream no está conectado. */
      private long pollIntervalSeconds = 5;

      public boolean isEnabled() {
        return enabled;
      }

      public void setEnabled(boolean enabled) {
        this.enabled = enabled;
      }

      public String getUrl() {
        return url;
      }

      public void setUrl(String url) {
        this.url = url;
      }

      public String getStreamUrl() {
        return streamUrl;
      }

      public void setStreamUrl(String streamUrl) {
        this.streamUrl = streamUrl;
      }

      public boolean isStreamEnabled() {
        return streamEnabled;
      }

      public void setStreamEnabled(boolean streamEnabled) {
        this.streamEnabled = streamEnabled;
      }

      public long getPollIntervalSeconds() {
        return pollIntervalSeconds;
      }

      public void setPollIntervalSeconds(long pollIntervalSeconds) {
        this.pollIntervalSeconds = pollIntervalSeconds;
      }
    }

    public String getMode() {
      return mode;
    }

    public void setMode(String mode) {
      this.mode = mode;
    }

    public String getVerifyUrl() {
      return verifyUrl;
    }

    public void setVerifyUrl(String verifyUrl) {
      this.verifyUrl = verifyUrl;
    }

    public String getValidatorClientId() {
      return validatorClientId;
    }

    public void setValidatorClientId(String validatorClientId) {
      this.validatorClientId = validatorClientId;
    }

    public String getValidatorClientSecret() {
      return validatorClientSecret;
    }

    public void setValidatorClientSecret(String validatorClientSecret) {
      this.validatorClientSecret = validatorClientSecret;
    }

    public long getCacheSeconds() {
      return cacheSeconds;
    }

    public void setCacheSeconds(long cacheSeconds) {
      this.cacheSeconds = cacheSeconds;
    }

    public Feed getFeed() {
      return feed;
    }
  }

  /** Verificación de {@code cnf} (prueba de posesión) de los access tokens. */
  public static class Confirmation {
    private final Dpop dpop = new Dpop();
    private final Mtls mtls = new Mtls();

    /** DPoP (RFC 9449). */
    public static class Dpop {
      /** Habilita la verificación (hace falta un store de {@code jti}: ver {@code memoryStore}). */
      private boolean enabled = true;

      /** Usa un store de {@code jti} en memoria (explícito: solo un nodo). */
      private boolean memoryStore = false;

      /** Antigüedad máxima y tolerancia a futuro de {@code iat}, en segundos. */
      private long maxAgeSeconds = 60;

      /** URL pública base (p. ej. {@code https://api.example.com}) para {@code htu}. */
      private String publicBaseUrl;

      public boolean isEnabled() {
        return enabled;
      }

      public void setEnabled(boolean enabled) {
        this.enabled = enabled;
      }

      public boolean isMemoryStore() {
        return memoryStore;
      }

      public void setMemoryStore(boolean memoryStore) {
        this.memoryStore = memoryStore;
      }

      public long getMaxAgeSeconds() {
        return maxAgeSeconds;
      }

      public void setMaxAgeSeconds(long maxAgeSeconds) {
        this.maxAgeSeconds = maxAgeSeconds;
      }

      public String getPublicBaseUrl() {
        return publicBaseUrl;
      }

      public void setPublicBaseUrl(String publicBaseUrl) {
        this.publicBaseUrl = publicBaseUrl;
      }
    }

    /** mTLS (RFC 8705). */
    public static class Mtls {
      /**
       * Habilita la verificación. El thumbprint sale de un bean {@code MtlsThumbprintProvider} de
       * la aplicación o, si no hay, del certificado que valida el contenedor.
       */
      private boolean enabled = false;

      public boolean isEnabled() {
        return enabled;
      }

      public void setEnabled(boolean enabled) {
        this.enabled = enabled;
      }
    }

    public Dpop getDpop() {
      return dpop;
    }

    public Mtls getMtls() {
      return mtls;
    }
  }

  /** JWKS remota. */
  public static class Jwks {
    /** URL de {@code /.well-known/jwks.json}. */
    private String uri;

    /** Vida de la caché en segundos. */
    private long ttlSeconds = 300;

    /** Separación mínima entre descargas en segundos. */
    private long cooldownSeconds = 30;

    public String getUri() {
      return uri;
    }

    public void setUri(String uri) {
      this.uri = uri;
    }

    public long getTtlSeconds() {
      return ttlSeconds;
    }

    public void setTtlSeconds(long ttlSeconds) {
      this.ttlSeconds = ttlSeconds;
    }

    public long getCooldownSeconds() {
      return cooldownSeconds;
    }

    public void setCooldownSeconds(long cooldownSeconds) {
      this.cooldownSeconds = cooldownSeconds;
    }
  }

  /** Introspección RFC 7662 para tokens opacos. */
  public static class Introspection {
    /** URL de {@code /oauth2/introspect}. */
    private String endpoint;

    /** Cliente confidencial que consulta. */
    private String clientId;

    /** Secreto del cliente. */
    private String clientSecret;

    /** Vida máxima de una respuesta activa en caché. */
    private long cacheSeconds = 30;

    public String getEndpoint() {
      return endpoint;
    }

    public void setEndpoint(String endpoint) {
      this.endpoint = endpoint;
    }

    public String getClientId() {
      return clientId;
    }

    public void setClientId(String clientId) {
      this.clientId = clientId;
    }

    public String getClientSecret() {
      return clientSecret;
    }

    public void setClientSecret(String clientSecret) {
      this.clientSecret = clientSecret;
    }

    public long getCacheSeconds() {
      return cacheSeconds;
    }

    public void setCacheSeconds(long cacheSeconds) {
      this.cacheSeconds = cacheSeconds;
    }
  }

  /** Versión de master key para recalcular secretos (GAK-1 derivado y {@code gcs1_}). */
  public static class MasterKey {
    /** Número de versión. */
    private long version;

    /** Raíz de 32 bytes en base64. */
    private String rootBase64;

    /** {@code active} o {@code verify-only}. */
    private String state = "verify-only";

    public long getVersion() {
      return version;
    }

    public void setVersion(long version) {
      this.version = version;
    }

    public String getRootBase64() {
      return rootBase64;
    }

    public void setRootBase64(String rootBase64) {
      this.rootBase64 = rootBase64;
    }

    public String getState() {
      return state;
    }

    public void setState(String state) {
      this.state = state;
    }
  }

  /** API keys GAK-1 validadas con {@code credentials/status} (solo {@code mode=local}). */
  public static class ApiKey {
    /** Habilita el modo. Exige master keys, tenant y statusUrl. */
    private boolean enabled = false;

    /** Prefijo de las keys. */
    private String prefix = "gdn";

    /** Entorno esperado ({@code live}, {@code test}...) o vacío. */
    private String env;

    /** Header que trae la key. */
    private String header = "x-api-key";

    /** Tenant con el que se derivaron las keys. */
    private String tenant;

    /** URL de {@code /v1/credentials/status}. */
    private String statusUrl;

    /** Caché positiva en segundos (máximo 60). */
    private long cacheSeconds = 60;

    /** Cliente validador con scope {@code credentials:read}. */
    private String validatorClientId;

    /** Secreto del validador. */
    private String validatorClientSecret;

    public boolean isEnabled() {
      return enabled;
    }

    public void setEnabled(boolean enabled) {
      this.enabled = enabled;
    }

    public String getPrefix() {
      return prefix;
    }

    public void setPrefix(String prefix) {
      this.prefix = prefix;
    }

    public String getEnv() {
      return env;
    }

    public void setEnv(String env) {
      this.env = env;
    }

    public String getHeader() {
      return header;
    }

    public void setHeader(String header) {
      this.header = header;
    }

    public String getTenant() {
      return tenant;
    }

    public void setTenant(String tenant) {
      this.tenant = tenant;
    }

    public String getStatusUrl() {
      return statusUrl;
    }

    public void setStatusUrl(String statusUrl) {
      this.statusUrl = statusUrl;
    }

    public long getCacheSeconds() {
      return cacheSeconds;
    }

    public void setCacheSeconds(long cacheSeconds) {
      this.cacheSeconds = cacheSeconds;
    }

    public String getValidatorClientId() {
      return validatorClientId;
    }

    public void setValidatorClientId(String validatorClientId) {
      this.validatorClientId = validatorClientId;
    }

    public String getValidatorClientSecret() {
      return validatorClientSecret;
    }

    public void setValidatorClientSecret(String validatorClientSecret) {
      this.validatorClientSecret = validatorClientSecret;
    }
  }

  /**
   * Requests firmados GRS-1 en modo local ({@code mode=local}); requiere beans {@code
   * Grs1KeyRegistry} y {@code NonceStore}.
   */
  public static class Grs1 {
    /** Habilita el modo. */
    private boolean enabled = false;

    /** Tolerancia de reloj en segundos. */
    private long skewSeconds = 300;

    /** Usa un store de nonces en memoria (explícito: solo un nodo, no apto para varios pods). */
    private boolean memoryNonceStore = false;

    public boolean isEnabled() {
      return enabled;
    }

    public void setEnabled(boolean enabled) {
      this.enabled = enabled;
    }

    public long getSkewSeconds() {
      return skewSeconds;
    }

    public void setSkewSeconds(long skewSeconds) {
      this.skewSeconds = skewSeconds;
    }

    public boolean isMemoryNonceStore() {
      return memoryNonceStore;
    }

    public void setMemoryNonceStore(boolean memoryNonceStore) {
      this.memoryNonceStore = memoryNonceStore;
    }
  }

  /** Guard de captcha ({@code siteverify} compatible con Turnstile). */
  public static class Captcha {
    /** URL de siteverify. Sin ella no hay guard. */
    private String siteverifyUrl;

    /** Secreta del sitio. */
    private String secret;

    /** Header con el token del widget. */
    private String header = "x-captcha-token";

    /** Hostnames aceptados (exactos o {@code *.dominio}); vacío = no se exige. */
    private List<String> hostnames = new ArrayList<String>();

    /** {@code closed} (default) u {@code open}: qué hacer si el servidor de captcha no responde. */
    private String failMode = "closed";

    public List<String> getHostnames() {
      return hostnames;
    }

    public void setHostnames(List<String> hostnames) {
      this.hostnames = hostnames;
    }

    public String getFailMode() {
      return failMode;
    }

    public void setFailMode(String failMode) {
      this.failMode = failMode;
    }

    /** {@code off}, {@code shadow} o {@code enforce}; vacío = el de {@code guardian.mode}. */
    private String mode;

    public String getMode() {
      return mode;
    }

    public void setMode(String mode) {
      this.mode = mode;
    }

    public String getSiteverifyUrl() {
      return siteverifyUrl;
    }

    public void setSiteverifyUrl(String siteverifyUrl) {
      this.siteverifyUrl = siteverifyUrl;
    }

    public String getSecret() {
      return secret;
    }

    public void setSecret(String secret) {
      this.secret = secret;
    }

    public String getHeader() {
      return header;
    }

    public void setHeader(String header) {
      this.header = header;
    }
  }

  /** Integración con Spring Security. */
  public static class Security {
    /** Rutas Ant sin credencial (p. ej. {@code /actuator/health}). */
    private List<String> publicPaths = new ArrayList<String>();

    /** Activa {@code @PreAuthorize}. */
    private boolean methodSecurity = true;

    public List<String> getPublicPaths() {
      return publicPaths;
    }

    public void setPublicPaths(List<String> publicPaths) {
      this.publicPaths = publicPaths;
    }

    public boolean isMethodSecurity() {
      return methodSecurity;
    }

    public void setMethodSecurity(boolean methodSecurity) {
      this.methodSecurity = methodSecurity;
    }
  }

  public boolean isEnabled() {
    return enabled;
  }

  public void setEnabled(boolean enabled) {
    this.enabled = enabled;
  }

  public String getMode() {
    return mode;
  }

  public void setMode(String mode) {
    this.mode = mode;
  }

  /**
   * Modo global ya validado.
   *
   * @return el modo de {@code guardian.mode}
   * @throws IllegalStateException si el valor es inválido
   */
  public GuardianMode resolveMode() {
    return parseMode(mode, "guardian.mode", null);
  }

  /**
   * Interpreta un modo de configuración con fallback.
   *
   * @param value valor o vacío
   * @param property nombre de la propiedad (para el error)
   * @param fallback modo si el valor está vacío; si es {@code null} rige {@code enforce}
   * @return modo
   * @throws IllegalStateException si el valor es inválido (el arranque falla: fallo cerrado)
   */
  static GuardianMode parseMode(String value, String property, GuardianMode fallback) {
    if (value == null || value.trim().isEmpty()) {
      return fallback == null ? GuardianMode.ENFORCE : fallback;
    }
    try {
      return GuardianMode.parse(value);
    } catch (IllegalArgumentException e) {
      throw new IllegalStateException(
          property + " tiene un valor inválido (off, shadow o enforce)");
    }
  }

  public String getIssuer() {
    return issuer;
  }

  public void setIssuer(String issuer) {
    this.issuer = issuer;
  }

  public String getAudience() {
    return audience;
  }

  public void setAudience(String audience) {
    this.audience = audience;
  }

  public String getProfile() {
    return profile;
  }

  public void setProfile(String profile) {
    this.profile = profile;
  }

  public long getLeewaySeconds() {
    return leewaySeconds;
  }

  public void setLeewaySeconds(long leewaySeconds) {
    this.leewaySeconds = leewaySeconds;
  }

  public boolean isAllowInsecureHttp() {
    return allowInsecureHttp;
  }

  public void setAllowInsecureHttp(boolean allowInsecureHttp) {
    this.allowInsecureHttp = allowInsecureHttp;
  }

  public int getMaxBodyBytes() {
    return maxBodyBytes;
  }

  public void setMaxBodyBytes(int maxBodyBytes) {
    this.maxBodyBytes = maxBodyBytes;
  }

  public Credentials getCredentials() {
    return credentials;
  }

  public Confirmation getConfirmation() {
    return confirmation;
  }

  public Jwks getJwks() {
    return jwks;
  }

  public Introspection getIntrospection() {
    return introspection;
  }

  public ApiKey getApiKey() {
    return apiKey;
  }

  public Grs1 getGrs1() {
    return grs1;
  }

  public Captcha getCaptcha() {
    return captcha;
  }

  public Security getSecurity() {
    return security;
  }

  public EmailRules getEmailRules() {
    return emailRules;
  }

  public List<MasterKey> getMasterKeys() {
    return masterKeys;
  }

  public void setMasterKeys(List<MasterKey> masterKeys) {
    this.masterKeys = masterKeys;
  }

  /**
   * Reglas de email de guardian ({@code POST /v1/email-rules/evaluate}). Se activa con {@code
   * guardian.email-rules.base-url}; el API Client necesita el scope {@code email-rules:evaluate}.
   */
  public static class EmailRules {
    /** URL base de guardian (https; p. ej. {@code https://auth.example.com}). */
    private String baseUrl;

    /** API Client (auth Basic) con scope {@code email-rules:evaluate}. */
    private String clientId;

    /** Secreto del API Client. */
    private String clientSecret;

    /**
     * {@code off}, {@code shadow} (evalúa y registra, nunca bloquea) o {@code enforce}; vacío = el
     * de {@code guardian.mode} (por defecto {@code enforce}).
     */
    private String mode;

    /** {@code closed} (bloquea) u {@code open} (permite) si el servicio no responde. */
    private String failMode = "closed";

    /** TTL máximo de un allow en caché, en segundos. */
    private long allowTtlSeconds = 300;

    /** TTL máximo de un deny en caché, en segundos. */
    private long denyTtlSeconds = 60;

    /** Segundos extra tras vencer en que una entrada se sirve si el servicio falla. */
    private long staleSeconds = 3600;

    /** Tope de entradas de la caché. */
    private int maxEntries = 10000;

    /** Timeout de cada consulta, en milisegundos. */
    private long timeoutMs = 2000;

    public String getBaseUrl() {
      return baseUrl;
    }

    public void setBaseUrl(String baseUrl) {
      this.baseUrl = baseUrl;
    }

    public String getClientId() {
      return clientId;
    }

    public void setClientId(String clientId) {
      this.clientId = clientId;
    }

    public String getClientSecret() {
      return clientSecret;
    }

    public void setClientSecret(String clientSecret) {
      this.clientSecret = clientSecret;
    }

    public String getMode() {
      return mode;
    }

    public void setMode(String mode) {
      this.mode = mode;
    }

    public String getFailMode() {
      return failMode;
    }

    public void setFailMode(String failMode) {
      this.failMode = failMode;
    }

    public long getAllowTtlSeconds() {
      return allowTtlSeconds;
    }

    public void setAllowTtlSeconds(long allowTtlSeconds) {
      this.allowTtlSeconds = allowTtlSeconds;
    }

    public long getDenyTtlSeconds() {
      return denyTtlSeconds;
    }

    public void setDenyTtlSeconds(long denyTtlSeconds) {
      this.denyTtlSeconds = denyTtlSeconds;
    }

    public long getStaleSeconds() {
      return staleSeconds;
    }

    public void setStaleSeconds(long staleSeconds) {
      this.staleSeconds = staleSeconds;
    }

    public int getMaxEntries() {
      return maxEntries;
    }

    public void setMaxEntries(int maxEntries) {
      this.maxEntries = maxEntries;
    }

    public long getTimeoutMs() {
      return timeoutMs;
    }

    public void setTimeoutMs(long timeoutMs) {
      this.timeoutMs = timeoutMs;
    }
  }
}
