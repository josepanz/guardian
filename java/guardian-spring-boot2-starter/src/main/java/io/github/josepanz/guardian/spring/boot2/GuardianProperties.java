package io.github.josepanz.guardian.spring.boot2;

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

  /** Emisor esperado ({@code iss}). Obligatorio con JWKS. */
  private String issuer;

  /** Audiencia esperada ({@code aud}). Obligatoria con JWKS. */
  private String audience;

  /** Tolerancia de reloj en segundos. */
  private long leewaySeconds = 0;

  /** Permite http hacia hosts no loopback (solo desarrollo). */
  private boolean allowInsecureHttp = false;

  /** Tope del cuerpo leído para firmas GRS-1. */
  private int maxBodyBytes = 1 << 20;

  private final Jwks jwks = new Jwks();
  private final Introspection introspection = new Introspection();
  private final ApiKey apiKey = new ApiKey();
  private final Grs1 grs1 = new Grs1();
  private final Captcha captcha = new Captcha();
  private final Security security = new Security();
  private List<MasterKey> masterKeys = new ArrayList<MasterKey>();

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

  /** API keys GAK-1 validadas con {@code credentials/status}. */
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

  /** Requests firmados GRS-1. Requiere beans {@code Grs1KeyRegistry} y {@code NonceStore}. */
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

  public List<MasterKey> getMasterKeys() {
    return masterKeys;
  }

  public void setMasterKeys(List<MasterKey> masterKeys) {
    this.masterKeys = masterKeys;
  }
}
