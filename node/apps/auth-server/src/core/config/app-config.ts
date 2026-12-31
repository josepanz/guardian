// Contrato de configuración tipada del auth-server. Patrón: objeto de configuración inmutable
// inyectado por token (APP_CONFIG): ningún módulo lee `process.env`; todo pasa por core/config.

import type { Locale } from "./locales";

export const APP_CONFIG = Symbol("APP_CONFIG");

export type NodeEnv = "development" | "test" | "production";
export type SigningAlgorithm = "ES256" | "RS256";
export type MasterKeyProviderName = "env" | "file" | "pkcs11" | "db";

export interface AppConfig {
  readonly nodeEnv: NodeEnv;
  readonly isProduction: boolean;
  readonly logLevel: "debug" | "info" | "warn" | "error";
  /** Issuer (`iss`) sin barra final; https obligatorio en producción. */
  readonly issuer: string;
  readonly databaseUrl: string;
  /** Sin URL, Redis es opcional: rate limit en memoria por pod (con warning al arrancar). */
  readonly redisUrl: string | undefined;
  /** Variables legadas (`DATABASE_URL`, `REDIS_URL`) usadas como fallback; se avisa al arrancar. */
  readonly deprecatedEnvVars: readonly string[];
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
    /** Provider `db`: de dónde sale la KEK (nunca de la base). */
    readonly kek: {
      /** Solo las variables `GUARDIAN_KEK_V<n>` (hex de 32 bytes). */
      readonly env: Readonly<Record<string, string | undefined>>;
      /** Ruta del archivo de cada versión de KEK (`GUARDIAN_KEK_FILES`). */
      readonly files: Readonly<Record<number, string>>;
    };
    /** `GUARDIAN_MASTER_KEY_BOOTSTRAP`: permite crear la v1 si la base no tiene ninguna versión. */
    readonly bootstrap: boolean;
    /** Cada cuántos segundos un pod con provider `db` relee los estados (rotación y retiro). */
    readonly reloadSeconds: number;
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
    /** Origen de admin-console (BFF same-origin); `undefined` en producción si no se configuró. */
    readonly adminConsoleUrl: string | undefined;
    readonly interactionTtlSeconds: number;
    readonly authCodeTtlSeconds: number;
    /** Device grant (RFC 8628): vida del `device_code` y del `user_code`. */
    readonly deviceCodeTtlSeconds: number;
    /** Device grant: intervalo mínimo de polling (sube 5 s por cada `slow_down`). */
    readonly devicePollIntervalSeconds: number;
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
    /** 0 = sin aviso; solo rige con `maxAgeDays` > 0: días previos al vencimiento en que se avisa. */
    readonly expiryWarningDays: number;
    readonly hibpEnabled: boolean;
    readonly hibpApiUrl: string;
    /** Verificaciones simultáneas de hashes heredados (bcrypt/PBKDF2/scrypt importados) en el proceso. */
    readonly legacyHashMaxConcurrency: number;
    /** Espera máxima de un login por un cupo de verificación heredada, en ms. */
    readonly legacyHashMaxWaitMs: number;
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
  /** Eventos de negocio por webhook (oleada 18c). */
  readonly webhooks: {
    /** Despachador del outbox en este proceso (apagable: `WEBHOOKS_DISPATCH_ENABLED=false`). */
    readonly dispatchEnabled: boolean;
    readonly dispatchIntervalMs: number;
    /** Entregas por ciclo. */
    readonly dispatchBatch: number;
    /** Retención de eventos y entregas terminados (días). */
    readonly retentionDays: number;
  };
  /** Branding (oleada 14b): orígenes https desde los que se admite la hoja de estilos de la fuente. */
  readonly branding: { readonly fontOrigins: readonly string[] };
  /** Reglas `map` de las fuentes de identidad: qué nombres de claim se pueden agregar. */
  readonly mapping: { readonly allowedClaims: readonly string[] };
  /** Auditoría de datos (oleada 14a): retención del log y anclaje periódico en `audit_event`. */
  readonly dataAudit: {
    readonly retentionDays: number;
    readonly anchorEnabled: boolean;
    readonly anchorIntervalSeconds: number;
  };
  /** Atestación de app del login nativo (oleada 20c). */
  readonly attestation: {
    /** Ruta de la cuenta de servicio de Google (JSON) para Play Integrity. */
    readonly playServiceAccountFile: string | undefined;
    /** Alternativa: el JSON en una variable de entorno. */
    readonly playServiceAccountJson: string | undefined;
    /** Grant de atestación de app: TTL del token y límites por minuto. */
    readonly tokenTtlSeconds: number;
    readonly ipRateLimit: number;
    /** Tope duro de intentos por minuto y por cliente; 0 = apagado. */
    readonly clientRateLimit: number;
    /** Fallos por minuto y por cliente antes de frenar a las IPs con fallos recientes. */
    readonly clientFailureLimit: number;
  };
  /** Salida a la red hacia IdP, LDAP y verificadores remotos (anti-SSRF). */
  readonly outbound: {
    /** `host` o `host:puerto` permitidos; vacío = ninguna salida (fallo cerrado). */
    readonly allowedHosts: readonly string[];
    /**
     * CIDR de redes no públicas a las que SÍ se permite salir (LDAP/SMTP/IdP interno). Vacío =
     * ninguna: loopback, privadas, link-local y metadata cloud quedan bloqueadas (anti-SSRF).
     */
    readonly allowPrivateCidrs: readonly string[];
    readonly timeoutMs: number;
    readonly maxResponseBytes: number;
    readonly breakerFailures: number;
    readonly breakerCooldownSeconds: number;
  };
  readonly adminApi: {
    /** `aud` que debe llevar el access token para usar la API de administración. */
    readonly audience: string;
  };
  readonly selfApi: {
    /** `aud` que debe llevar el access token para el autoservicio de cuenta (`/v1/me`). */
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
  readonly mfa: MfaConfig;
  readonly captcha: CaptchaConfig;
  /** `AUTH_HONEYPOT_FIELD`: campo señuelo de login, registro y reset; vacío = apagado. */
  readonly honeypotField: string;
  readonly notifications: NotificationsConfig;
  readonly makerChecker: {
    readonly enabled: boolean;
    readonly ttlSeconds: number;
  };
  readonly telemetry: {
    readonly enabled: boolean;
    readonly serviceName: string;
    readonly otlpEndpoint: string | undefined;
  };
  /** Despliegue en un solo servicio (oleada 18d): el server sirve las UIs. Apagado por defecto. */
  readonly ui: UiConfig;
  /** Tareas de arranque opt-in (migraciones con lock y seed). Apagadas por defecto. */
  readonly startup: StartupConfig;
}

/** Servir login-ui y admin-console desde el propio auth-server (misma postura de seguridad que nginx). */
export interface UiConfig {
  readonly enabled: boolean;
  /** Directorio con `login/` y `admin/` (cada uno, el `dist` de su Vite). */
  readonly dir: string;
  /** Orígenes https extra de la CSP (mismas variables que la imagen nginx). */
  readonly fontOrigins: readonly string[];
  readonly styleOrigins: readonly string[];
  readonly imgOrigins: readonly string[];
}

export interface StartupConfig {
  /** Corre `prisma migrate deploy` antes de escuchar, bajo un advisory lock de PostgreSQL. */
  readonly migrateOnStart: boolean;
  /** Conexión directa (sin pooler de transacciones) para migrar; por defecto, la de la app. */
  readonly migrateDatabaseUrl: string | undefined;
  readonly migrateTimeoutSeconds: number;
  readonly prismaCli: string | undefined;
  readonly schemaPath: string | undefined;
  /** Corre el seed idempotente (`dist/cli/seed.js`) tras migrar, bajo el mismo lock. */
  readonly seedOnStart: boolean;
}

/** Motor de captcha (oleada 9): TTL, gracia de rotación, ventana de riesgo y rate limit propio. */
export interface CaptchaConfig {
  /** TTL del token GCT-1 (máximo 600 s por la spec). */
  readonly tokenTtlSeconds: number;
  readonly challengeTtlSeconds: number;
  readonly secretGraceSeconds: number;
  readonly siteKeyGraceSeconds: number;
  /** Ventana en la que los fallos recientes de una IP suman a la escalera de riesgo. */
  readonly failureWindowSeconds: number;
  readonly metricsRetentionDays: number;
  /** Retención del log de eventos por sitio (`captcha_event`). */
  readonly eventsRetentionDays: number;
  /** Límites por minuto e IP de cada familia de endpoints. */
  readonly issueRateLimit: number;
  readonly redeemRateLimit: number;
  readonly siteverifyRateLimit: number;
}

export type MfaMode = "required" | "optional" | "off";

/** MFA (oleada 8): política por defecto del tenant y relying party de WebAuthn. */
export interface MfaConfig {
  /** Modo si el tenant no define política propia. */
  readonly defaultMode: MfaMode;
  /** Nombre del emisor que muestra la app autenticadora (otpauth `issuer`). */
  readonly issuerName: string;
  readonly otpCooldownSeconds: number;
  readonly webauthn: {
    readonly rpId: string;
    readonly rpName: string;
    /** Orígenes desde los que se acepta una ceremonia (por defecto, el de login-ui). */
    readonly origins: readonly string[];
  };
}

/** Notificaciones (oleada 8). Un proveedor ausente en `providers` no está configurado. */
export interface NotificationsConfig {
  /** Cadena explícita por canal; `undefined` = todos los proveedores configurados en orden fijo. */
  readonly smsChain: readonly string[] | undefined;
  readonly emailChain: readonly string[] | undefined;
  /** `NOTIFY_SMS_PROVIDERS=none`: canal SMS apagado a propósito (aunque haya filas en la base). */
  readonly smsDisabled: boolean;
  /** Prefijo `+<código>` para teléfonos sin prefijo internacional. */
  readonly defaultPhonePrefix: string | undefined;
  readonly defaultLocale: Locale;
  readonly emailFrom: string | undefined;
  readonly providerTimeoutMs: number;
  readonly breaker: {
    readonly errorThresholdPercentage: number;
    readonly volumeThreshold: number;
    readonly resetTimeoutMs: number;
  };
  readonly providers: {
    readonly twilio?: { accountSid: string; authToken: string; from: string };
    readonly infobip?: { baseUrl: string; apiKey: string; from: string | undefined };
    readonly awsSns?: { region: string; senderId: string | undefined };
    readonly smtp?: {
      host: string;
      port: number;
      secure: boolean;
      user: string | undefined;
      password: string | undefined;
    };
    readonly ses?: { region: string };
    readonly sendgrid?: { apiKey: string };
  };
}
