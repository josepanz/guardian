// Contrato de configuración tipada del auth-server. Patrón: objeto de configuración inmutable
// inyectado por token (APP_CONFIG): ningún módulo lee `process.env`; todo pasa por core/config.

export const APP_CONFIG = Symbol("APP_CONFIG");

export type NodeEnv = "development" | "test" | "production";
export type SigningAlgorithm = "ES256" | "RS256";
export type MasterKeyProviderName = "env" | "file" | "pkcs11";

export interface AppConfig {
  readonly nodeEnv: NodeEnv;
  readonly isProduction: boolean;
  readonly logLevel: "debug" | "info" | "warn" | "error";
  /** Issuer (`iss`) sin barra final; https obligatorio en producción. */
  readonly issuer: string;
  readonly databaseUrl: string;
  /** Sin URL, Redis es opcional: rate limit en memoria por pod (con warning al arrancar). */
  readonly redisUrl: string | undefined;
  readonly http: {
    readonly host: string;
    readonly port: number;
    readonly bodyLimitBytes: number;
    /** IP o CIDR de los proxies de confianza (vacío = no confiar en `X-Forwarded-For`). */
    readonly trustedProxies: readonly string[];
    /** Allowlist exacta de orígenes CORS (vacía = ningún origen cruzado). */
    readonly corsAllowedOrigins: readonly string[];
    readonly hsts: boolean;
  };
  readonly throttle: {
    readonly ttlSeconds: number;
    readonly limit: number;
    /** Límite por minuto e IP de los formularios públicos (registro, reset, verificación). */
    readonly formLimit: number;
  };
  readonly masterKey: {
    readonly provider: MasterKeyProviderName;
    /** Solo las variables `GUARDIAN_ROOT_V<n>` y `GUARDIAN_ROOT_STATES` (provider `env`). */
    readonly env: Readonly<Record<string, string | undefined>>;
    /** Ruta del archivo de cada versión (provider `file`). */
    readonly files: Readonly<Record<number, string>>;
    readonly states: string | undefined;
  };
  readonly signing: {
    readonly alg: SigningAlgorithm;
    readonly rotationEnabled: boolean;
    readonly rotationDays: number;
    readonly rotationCheckSeconds: number;
    /** TTL máximo de un access token: una clave retirada se publica al menos este tiempo más. */
    readonly accessTokenMaxTtlSeconds: number;
    readonly clockSkewSeconds: number;
    readonly jwksCacheSeconds: number;
  };
  readonly oauth: {
    /** URL base de login-ui (sin barra final); el servidor redirige ahí con `interaction_id`. */
    readonly loginUiUrl: string;
    readonly interactionTtlSeconds: number;
    readonly authCodeTtlSeconds: number;
    readonly parTtlSeconds: number;
    /** Ventana de antigüedad de `iat` de una prueba DPoP. */
    readonly dpopMaxAgeSeconds: number;
    /** Vida máxima aceptada de una client assertion (`exp - iat`). */
    readonly clientAssertionMaxSeconds: number;
    readonly cookieSameSite: "Strict" | "Lax";
  };
  readonly login: {
    readonly maxFailedAttempts: number;
    readonly lockoutSeconds: number;
    readonly lockoutMaxSeconds: number;
    /** Bloqueo progresivo por IP (se acumula entre cuentas). */
    readonly ipMaxFailedAttempts: number;
    readonly ipLockoutSeconds: number;
    readonly ipLockoutMaxSeconds: number;
    /** Sin fallos durante esta ventana, el contador de la IP vuelve a cero. */
    readonly ipWindowSeconds: number;
  };
  readonly password: {
    /** 0 = sin vencimiento (NIST 800-63B); solo se activa por configuración. */
    readonly maxAgeDays: number;
    readonly hibpEnabled: boolean;
    readonly hibpApiUrl: string;
  };
  readonly userTokens: {
    readonly emailVerificationTtlSeconds: number;
    readonly passwordResetTtlSeconds: number;
  };
  readonly sso: {
    readonly enabled: boolean;
    /** Vida absoluta de la sesión de navegador. */
    readonly ttlSeconds: number;
  };
  readonly purge: {
    readonly enabled: boolean;
    readonly intervalSeconds: number;
    /** Cuánto se conservan los refresh tokens vencidos (detección de reuso tardío). */
    readonly refreshRetentionSeconds: number;
  };
  /** Salida a la red hacia IdP, LDAP y verificadores remotos (anti-SSRF). */
  readonly outbound: {
    /** `host` o `host:puerto` permitidos; vacío = ninguna salida (fallo cerrado). */
    readonly allowedHosts: readonly string[];
    readonly timeoutMs: number;
    readonly maxResponseBytes: number;
    readonly breakerFailures: number;
    readonly breakerCooldownSeconds: number;
  };
  readonly adminApi: {
    /** `aud` que debe llevar el access token para usar la API de administración. */
    readonly audience: string;
  };
  /** API Client unificado: modos basic, api_key, client_credentials y signed (oleada 7). */
  readonly clientApi: {
    /** `aud` que debe llevar el access token M2M para usar las rutas `@ClientAuth` del servidor. */
    readonly audience: string;
    /** Skew de reloj de GRS-1 (spec/GRS-1 §5); el nonce vive 2 x skew. */
    readonly grsSkewSeconds: number;
    /** Caché de verificación positiva (GAK-1 §5: 60 s como máximo, sin stale). */
    readonly cacheSeconds: number;
    readonly apiKeyPrefix: string;
    /** `env` de las API keys GAK-1 que se emiten (live, test...). */
    readonly apiKeyEnv: string;
    readonly sseHeartbeatSeconds: number;
    /** Cuánto se conserva el feed de revocaciones (los validadores lo leen con `?since`). */
    readonly eventRetentionSeconds: number;
  };
  readonly makerChecker: {
    readonly enabled: boolean;
    readonly ttlSeconds: number;
  };
  readonly telemetry: {
    readonly enabled: boolean;
    readonly serviceName: string;
    readonly otlpEndpoint: string | undefined;
  };
}
