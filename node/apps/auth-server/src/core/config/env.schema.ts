// Validación de entorno con Joi. Patrón: fail-fast en el borde — se valida y se tipa una sola vez
// al arrancar; todo valor tiene un default seguro o la validación falla (fallo cerrado).
// Esta función es pura: recibe un registro, nunca lee `process.env` (eso vive en load-config.ts).
import { isIP } from "node:net";
import { assertOriginAllowlist } from "@josepanz/guardian-core";
import Joi from "joi";
import { parseCidrs } from "../../common/ip-policy";
import { buildCaptchaConfig, captchaKeys } from "./captcha.schema";
import { LOGIN_LIMITS, type Range } from "./login-limits";
import { buildStartupConfig, buildUiConfig, standaloneKeys } from "./standalone.schema";
import { buildMfaConfig, buildNotificationsConfig, mfaNotifyKeys } from "./mfa-notify.schema";
import { CLAIM_NAME, isReservedClaim } from "../../common/reserved-claims";
import type { AppConfig, MasterKeyProviderName, NodeEnv, SigningAlgorithm } from "./app-config";
import { expandTrustedProxies } from "./cloudflare-ranges";

const range = (r: Range): Joi.NumberSchema => Joi.number().integer().min(r.min).max(r.max);

export type RawEnv = Readonly<Record<string, string | undefined>>;

/** Error de configuración: lista las variables inválidas, nunca sus valores. */
export class ConfigError extends Error {
  constructor(readonly problems: readonly string[]) {
    super(`Configuración inválida: ${problems.join("; ")}`);
    this.name = "ConfigError";
  }
}

const ROOT_VAR = /^GUARDIAN_ROOT_V[1-9][0-9]{0,9}$/;
const ROOT_VAR_PREFIX = "GUARDIAN_ROOT_V";
const KEK_VAR = /^GUARDIAN_KEK_V[1-9][0-9]{0,9}$/;

const isMappableClaimName = (name: string): boolean =>
  CLAIM_NAME.test(name) && !isReservedClaim(name);

const csv = (value: string): string[] =>
  value
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s !== "");

function validCidrOrIp(entry: string): boolean {
  const [addr, bits, ...rest] = entry.split("/");
  if (addr === undefined || rest.length > 0) return false;
  const family = isIP(addr);
  if (family === 0) return false;
  if (bits === undefined) return true;
  const n = Number(bits);
  return /^[0-9]{1,3}$/.test(bits) && n >= 0 && n <= (family === 4 ? 32 : 128);
}

const rootsPattern = Joi.string().pattern(/^[0-9a-fA-F]{64,}$/);

const schema = Joi.object<Record<string, unknown>>({
  NODE_ENV: Joi.string().valid("development", "test", "production").default("development"),
  LOG_LEVEL: Joi.string().valid("debug", "info", "warn", "error").default("info"),
  HOST: Joi.string().default("0.0.0.0"),
  PORT: Joi.number().port().default(3000),
  ISSUER_URL: Joi.string().uri({ scheme: ["http", "https"] }),
  GUARDIAN_DATABASE_URL: Joi.string()
    .uri({ scheme: ["postgres", "postgresql"] })
    .required(),
  GUARDIAN_REDIS_URL: Joi.string()
    .uri({ scheme: ["redis", "rediss"] })
    .allow(""),
  BODY_LIMIT_BYTES: Joi.number().integer().min(1024).max(10_485_760).default(102_400),
  TRUSTED_PROXIES: Joi.string().allow("").default(""),
  CORS_ALLOWED_ORIGINS: Joi.string().allow("").default(""),
  GUARDIAN_BRANDING_FONT_ORIGINS: Joi.string().allow("").default(""),
  // Nombres de claim que las reglas `map` de una fuente de identidad pueden agregar (vacío = ninguno).
  GUARDIAN_MAPPED_CLAIMS_ALLOWED: Joi.string().allow("").default(""),
  THROTTLE_TTL_SECONDS: Joi.number().integer().min(1).max(3600).default(60),
  THROTTLE_LIMIT: Joi.number().integer().min(1).max(100_000).default(120),
  FORM_THROTTLE_LIMIT: Joi.number().integer().min(1).max(10_000).default(10),
  MASTER_KEY_PROVIDER: Joi.string().valid("env", "file", "pkcs11", "db").default("env"),
  MASTER_KEY_ALLOW_ENV_IN_PRODUCTION: Joi.boolean().default(false),
  MASTER_KEY_FILES: Joi.string().allow("").default(""),
  GUARDIAN_ROOT_STATES: Joi.string().allow(""),
  GUARDIAN_KEK_FILES: Joi.string().allow("").default(""),
  GUARDIAN_MASTER_KEY_BOOTSTRAP: Joi.boolean().default(false),
  MASTER_KEY_RELOAD_SECONDS: Joi.number().integer().min(5).max(3600).default(30),
  SIGNING_ALG: Joi.string().valid("ES256", "RS256").default("ES256"),
  SIGNING_ROTATION_ENABLED: Joi.boolean().default(true),
  SIGNING_KEY_ROTATION_DAYS: Joi.number().integer().min(1).max(365).default(30),
  SIGNING_ROTATION_CHECK_SECONDS: Joi.number().integer().min(60).max(86_400).default(3600),
  ACCESS_TOKEN_MAX_TTL_SECONDS: Joi.number().integer().min(300).max(900).default(900),
  CLOCK_SKEW_SECONDS: Joi.number().integer().min(0).max(300).default(60),
  JWKS_CACHE_SECONDS: Joi.number().integer().min(0).max(86_400).default(300),
  LOGIN_UI_URL: Joi.string().uri({ scheme: ["http", "https"] }),
  // Origen de admin-console (BFF same-origin); sin valor: localhost solo fuera de producción.
  ADMIN_CONSOLE_URL: Joi.string()
    .uri({ scheme: ["http", "https"] })
    .allow(""),
  INTERACTION_TTL_SECONDS: Joi.number().integer().min(60).max(3600).default(600),
  AUTH_CODE_TTL_SECONDS: Joi.number().integer().min(10).max(300).default(60),
  AUTH_HONEYPOT_FIELD: Joi.string()
    .allow("")
    .pattern(/^[A-Za-z][A-Za-z0-9_-]{0,63}$/)
    .invalid("email", "password", "token", "displayName", "acceptedDocuments", "attributes")
    .default(""),
  // Device authorization grant (RFC 8628): vida del device_code/user_code (§3.2: corta) y intervalo
  // mínimo de polling (§3.5); el servidor lo sube 5 s en cada `slow_down`.
  DEVICE_CODE_TTL_SECONDS: Joi.number().integer().min(60).max(1800).default(900),
  DEVICE_POLL_INTERVAL_SECONDS: Joi.number().integer().min(1).max(60).default(5),
  // Grant de atestación de app: TTL del token y límites por minuto (desafío y canje, cada uno).
  APP_ATTESTATION_TOKEN_TTL_SECONDS: Joi.number().integer().min(60).max(900).default(600),
  APP_ATTESTATION_IP_RATE_LIMIT: Joi.number().integer().min(1).max(100_000).default(30),
  // Tope DURO de intentos por minuto y por cliente (0 = apagado): lo comparten todas las instalaciones y
  // cualquiera puede agotarlo; el freno por cliente que importa es el de fallos (abajo).
  APP_ATTESTATION_CLIENT_RATE_LIMIT: Joi.number().integer().min(0).max(1_000_000).default(0),
  APP_ATTESTATION_CLIENT_FAILURE_LIMIT: Joi.number().integer().min(1).max(1_000_000).default(60),
  PAR_TTL_SECONDS: Joi.number().integer().min(10).max(600).default(90),
  DPOP_MAX_AGE_SECONDS: Joi.number().integer().min(10).max(300).default(60),
  CLIENT_ASSERTION_MAX_SECONDS: Joi.number().integer().min(30).max(600).default(300),
  COOKIE_SAME_SITE: Joi.string().valid("Strict", "Lax").default("Strict"),
  LOGIN_MAX_FAILED_ATTEMPTS: range(LOGIN_LIMITS.maxFailedAttempts).default(5),
  LOGIN_LOCKOUT_SECONDS: range(LOGIN_LIMITS.lockoutSeconds).default(30),
  LOGIN_LOCKOUT_MAX_SECONDS: range(LOGIN_LIMITS.lockoutMaxSeconds).default(3600),
  LOGIN_IP_MAX_FAILED_ATTEMPTS: range(LOGIN_LIMITS.ipMaxFailedAttempts).default(20),
  LOGIN_IP_LOCKOUT_SECONDS: range(LOGIN_LIMITS.ipLockoutSeconds).default(60),
  LOGIN_IP_LOCKOUT_MAX_SECONDS: range(LOGIN_LIMITS.ipLockoutMaxSeconds).default(3600),
  LOGIN_IP_WINDOW_SECONDS: Joi.number().integer().min(60).max(86_400).default(900),
  PASSWORD_MAX_AGE_DAYS: Joi.number().integer().min(0).max(3650).default(0),
  PASSWORD_EXPIRY_WARNING_DAYS: Joi.number().integer().min(0).max(365).default(0),
  LEGACY_HASH_MAX_CONCURRENCY: Joi.number().integer().min(1).max(16).default(2),
  LEGACY_HASH_MAX_WAIT_MS: Joi.number().integer().min(0).max(30_000).default(2000),
  HIBP_ENABLED: Joi.boolean().default(false),
  HIBP_API_URL: Joi.string()
    .uri({ scheme: ["http", "https"] })
    .default("https://api.pwnedpasswords.com/range"),
  EMAIL_VERIFICATION_TTL_SECONDS: Joi.number().integer().min(300).max(604_800).default(86_400),
  PASSWORD_RESET_TTL_SECONDS: Joi.number().integer().min(300).max(86_400).default(1800),
  SSO_ENABLED: Joi.boolean().default(true),
  SSO_TTL_SECONDS: Joi.number().integer().min(300).max(2_592_000).default(28_800),
  PURGE_ENABLED: Joi.boolean().default(true),
  PURGE_INTERVAL_SECONDS: Joi.number().integer().min(60).max(86_400).default(3600),
  PURGE_REFRESH_RETENTION_SECONDS: Joi.number().integer().min(0).max(2_592_000).default(604_800),
  // Eventos de negocio por webhook (oleada 18c): despachador del outbox y retención de entregas.
  WEBHOOKS_DISPATCH_ENABLED: Joi.boolean().default(true),
  WEBHOOKS_DISPATCH_INTERVAL_MS: Joi.number().integer().min(500).max(3_600_000).default(5000),
  WEBHOOKS_DISPATCH_BATCH: Joi.number().integer().min(1).max(500).default(25),
  WEBHOOKS_RETENTION_DAYS: Joi.number().integer().min(1).max(3650).default(30),
  GUARDIAN_DATA_AUDIT_RETENTION_DAYS: Joi.number().integer().min(1).max(36_500).default(365),
  GUARDIAN_DATA_AUDIT_ANCHOR_ENABLED: Joi.boolean().default(true),
  GUARDIAN_DATA_AUDIT_ANCHOR_INTERVAL_SECONDS: Joi.number()
    .integer()
    .min(60)
    .max(86_400)
    .default(300),
  OUTBOUND_ALLOWED_HOSTS: Joi.string().allow("").default(""),
  OUTBOUND_ALLOW_PRIVATE_CIDRS: Joi.string().allow("").default(""),
  // Atestación de app (oleada 20c): cuenta de servicio de Google para decodificar tokens de Play
  // Integrity. Archivo (preferido) o JSON en la variable; sin ninguna, Android no se puede verificar.
  PLAY_INTEGRITY_SERVICE_ACCOUNT_FILE: Joi.string().max(1024).optional(),
  PLAY_INTEGRITY_SERVICE_ACCOUNT_JSON: Joi.string().max(16_384).optional(),
  OUTBOUND_TIMEOUT_MS: Joi.number().integer().min(500).max(30_000).default(5000),
  OUTBOUND_MAX_RESPONSE_BYTES: Joi.number().integer().min(1024).max(5_242_880).default(262_144),
  OUTBOUND_BREAKER_FAILURES: Joi.number().integer().min(1).max(100).default(5),
  OUTBOUND_BREAKER_COOLDOWN_SECONDS: Joi.number().integer().min(1).max(3600).default(30),
  ADMIN_API_AUDIENCE: Joi.string().max(512).allow(""),
  SELF_API_AUDIENCE: Joi.string().max(512).allow(""),
  MAKER_CHECKER_ENABLED: Joi.boolean().default(false),
  MAKER_CHECKER_TTL_SECONDS: Joi.number().integer().min(300).max(2_592_000).default(86_400),
  CLIENT_API_AUDIENCE: Joi.string().max(512).allow(""),
  GRS_SKEW_SECONDS: Joi.number().integer().min(1).max(300).default(300),
  CLIENT_CACHE_SECONDS: Joi.number().integer().min(1).max(60).default(60),
  API_KEY_PREFIX: Joi.string()
    .pattern(/^[a-z]{2,8}$/)
    .default("gdn"),
  API_KEY_ENV: Joi.string()
    .pattern(/^[a-z0-9]{2,8}$/)
    .default("live"),
  SSE_HEARTBEAT_SECONDS: Joi.number().integer().min(5).max(60).default(20),
  CREDENTIAL_EVENT_RETENTION_SECONDS: Joi.number()
    .integer()
    .min(3600)
    .max(2_592_000)
    .default(604_800),
  ...mfaNotifyKeys,
  ...captchaKeys,
  ...standaloneKeys,
  OTEL_ENABLED: Joi.boolean().default(false),
  OTEL_SERVICE_NAME: Joi.string().default("guardian-auth-server"),
  OTEL_EXPORTER_OTLP_ENDPOINT: Joi.string()
    .uri({ scheme: ["http", "https"] })
    .allow(""),
})
  .pattern(ROOT_VAR, rootsPattern)
  .pattern(KEK_VAR, Joi.string().pattern(/^[0-9a-fA-F]{64}$/))
  .unknown(true);

/** Variables que la validación conoce (sin las `GUARDIAN_ROOT_V<n>`, que son un patrón). */
export const KNOWN_ENV_VARS: readonly string[] = describedKeys();

function describedKeys(): string[] {
  const described: unknown = schema.describe();
  if (typeof described !== "object" || described === null) return [];
  const keys: unknown = Reflect.get(described, "keys");
  return typeof keys === "object" && keys !== null ? Object.keys(keys) : [];
}

function parseFiles(
  raw: string,
  problems: string[],
  name = "MASTER_KEY_FILES",
): Record<number, string> {
  const files: Record<number, string> = {};
  for (const pair of csv(raw)) {
    const sep = pair.indexOf(":");
    const version = Number(pair.slice(0, sep));
    const path = pair.slice(sep + 1);
    if (sep < 1 || !Number.isInteger(version) || version < 1 || path === "") {
      problems.push(`${name}: formato esperado \`1:/ruta,2:/ruta\``);
      return {};
    }
    files[version] = path;
  }
  return files;
}

function normalizeIssuer(raw: string | undefined, production: boolean, problems: string[]): string {
  const issuer = (raw ?? "http://localhost:3000").replace(/\/+$/, "");
  if (production && raw === undefined) problems.push("ISSUER_URL es obligatoria en producción");
  const url = new URL(issuer);
  if (production && url.protocol !== "https:") {
    problems.push("ISSUER_URL debe ser https en producción");
  }
  if (url.search !== "" || url.hash !== "")
    problems.push("ISSUER_URL no admite query ni fragmento");
  return issuer;
}

function normalizeLoginUiUrl(raw: string | undefined, production: boolean, problems: string[]) {
  const url = (raw ?? "http://localhost:5174").replace(/\/+$/, "");
  if (production && raw === undefined) problems.push("LOGIN_UI_URL es obligatoria en producción");
  const parsed = new URL(url);
  if (production && parsed.protocol !== "https:") {
    problems.push("LOGIN_UI_URL debe ser https en producción");
  }
  if (parsed.search !== "" || parsed.hash !== "") {
    problems.push("LOGIN_UI_URL no admite query ni fragmento");
  }
  return url;
}

function normalizeAdminConsoleUrl(
  raw: string | undefined,
  production: boolean,
  problems: string[],
): string | undefined {
  if (raw === undefined) return production ? undefined : "http://localhost:5175";
  const url = raw.replace(/\/+$/, "");
  const parsed = new URL(url);
  if (production && parsed.protocol !== "https:") {
    problems.push("ADMIN_CONSOLE_URL debe ser https en producción");
  }
  if (parsed.search !== "" || parsed.hash !== "" || parsed.pathname !== "/") {
    problems.push("ADMIN_CONSOLE_URL: se espera solo el origen (sin path, query ni fragmento)");
  }
  return url;
}

/** Variables legadas aceptadas como fallback de las propias (con warning de deprecación). */
const LEGACY_FALLBACKS: readonly (readonly [string, string])[] = [
  ["DATABASE_URL", "GUARDIAN_DATABASE_URL"],
  ["REDIS_URL", "GUARDIAN_REDIS_URL"],
];

/**
 * Aplica el fallback `DATABASE_URL` -> `GUARDIAN_DATABASE_URL` (y Redis). La variable propia, si
 * está definida y no vacía, siempre gana; la legada solo se usa si falta. Devuelve el entorno
 * normalizado (sin las legadas) y los nombres legados que se usaron.
 */
export function applyLegacyEnv(raw: RawEnv): { env: RawEnv; deprecated: string[] } {
  const legacyNames = new Set(LEGACY_FALLBACKS.map(([legacy]) => legacy));
  const env: Record<string, string | undefined> = Object.fromEntries(
    Object.entries(raw).filter(([name]) => !legacyNames.has(name)),
  );
  const deprecated: string[] = [];
  for (const [legacy, own] of LEGACY_FALLBACKS) {
    const legacyValue = raw[legacy];
    const ownValue = env[own];
    if (
      legacyValue !== undefined &&
      legacyValue !== "" &&
      (ownValue === undefined || ownValue === "")
    ) {
      env[own] = legacyValue;
      deprecated.push(legacy);
    }
  }
  return { env, deprecated };
}

/** Valida y tipa el entorno. Lanza `ConfigError` con las variables inválidas (sin valores). */
export function parseEnv(input: RawEnv): AppConfig {
  const { env: raw, deprecated } = applyLegacyEnv(input);
  const result = schema.validate(raw, { abortEarly: false, convert: true });
  if (result.error !== undefined) {
    throw new ConfigError(result.error.details.map((d) => `${d.path.join(".")} (${d.type})`));
  }
  const env = result.value;
  const problems: string[] = [];
  const str = (k: string): string | undefined => {
    const v = env[k];
    return typeof v === "string" && v !== "" ? v : undefined;
  };

  const nodeEnv = env.NODE_ENV as NodeEnv;
  const isProduction = nodeEnv === "production";
  const provider = env.MASTER_KEY_PROVIDER as MasterKeyProviderName;
  const allowEnvInProduction = env.MASTER_KEY_ALLOW_ENV_IN_PRODUCTION === true;

  // `cloudflare` expande los rangos publicados de Cloudflare (Render y otros PaaS lo ponen delante).
  const trustedProxies = expandTrustedProxies(csv(str("TRUSTED_PROXIES") ?? ""));
  if (!trustedProxies.every(validCidrOrIp)) problems.push("TRUSTED_PROXIES: IP o CIDR inválido");

  const corsAllowedOrigins = csv(str("CORS_ALLOWED_ORIGINS") ?? "");
  try {
    assertOriginAllowlist(corsAllowedOrigins);
  } catch {
    problems.push("CORS_ALLOWED_ORIGINS: origen inválido (esquema://host[:puerto], sin path)");
  }

  const fontOrigins = csv(str("GUARDIAN_BRANDING_FONT_ORIGINS") ?? "").map((o) => {
    try {
      const u = new URL(o);
      if (u.protocol === "https:" && u.origin === o.replace(/\/$/, "")) return u.origin;
    } catch {
      // cae al problema de abajo
    }
    problems.push(
      "GUARDIAN_BRANDING_FONT_ORIGINS: origen https inválido (https://host[:puerto], sin path)",
    );
    return o;
  });

  const mappedClaims = csv(str("GUARDIAN_MAPPED_CLAIMS_ALLOWED") ?? "");
  for (const name of mappedClaims) {
    if (!isMappableClaimName(name)) {
      problems.push(
        "GUARDIAN_MAPPED_CLAIMS_ALLOWED: nombre de claim inválido o reservado (sub, iss, aud, exp, iat, nbf, jti, scope, cnf, tenant...)",
      );
      break;
    }
  }

  const rootEnv: Record<string, string | undefined> = {};
  for (const [name, v] of Object.entries(env)) {
    if (ROOT_VAR.test(name) && typeof v === "string") rootEnv[name] = v;
  }
  const rootStates = str("GUARDIAN_ROOT_STATES");
  if (rootStates !== undefined) rootEnv.GUARDIAN_ROOT_STATES = rootStates;

  const kekEnv: Record<string, string | undefined> = {};
  for (const [name, v] of Object.entries(env)) {
    if (KEK_VAR.test(name) && typeof v === "string") kekEnv[name] = v;
  }
  const kekFiles = parseFiles(str("GUARDIAN_KEK_FILES") ?? "", problems, "GUARDIAN_KEK_FILES");
  const files = parseFiles(str("MASTER_KEY_FILES") ?? "", problems);
  if (provider === "pkcs11") {
    problems.push(
      "MASTER_KEY_PROVIDER=pkcs11 no está implementado todavía (HSM en el roadmap): usar env (solo desarrollo), file o db",
    );
  }
  if (provider === "env" && Object.keys(rootEnv).every((k) => !k.startsWith(ROOT_VAR_PREFIX))) {
    problems.push("MASTER_KEY_PROVIDER=env requiere al menos una GUARDIAN_ROOT_V<n>");
  }
  if (provider === "file" && Object.keys(files).length === 0) {
    problems.push("MASTER_KEY_PROVIDER=file requiere MASTER_KEY_FILES");
  }
  if (provider === "env" && isProduction && env.MASTER_KEY_ALLOW_ENV_IN_PRODUCTION !== true) {
    problems.push("MASTER_KEY_PROVIDER=env no se permite en producción");
  }
  if (provider === "db") {
    if (Object.keys(kekEnv).length === 0 && Object.keys(kekFiles).length === 0) {
      problems.push("MASTER_KEY_PROVIDER=db requiere GUARDIAN_KEK_FILES o GUARDIAN_KEK_V<n>");
    }
    if (isProduction && Object.keys(kekEnv).length > 0 && !allowEnvInProduction) {
      problems.push("GUARDIAN_KEK_V<n> no se permite en producción: usar GUARDIAN_KEK_FILES");
    }
  }

  const outboundHosts = csv(str("OUTBOUND_ALLOWED_HOSTS") ?? "").map((h) => h.toLowerCase());
  if (!outboundHosts.every((h) => /^[a-z0-9.-]+(:[0-9]{1,5})?$/.test(h))) {
    problems.push("OUTBOUND_ALLOWED_HOSTS: se espera host o host:puerto, sin esquema ni path");
  }
  const allowPrivateCidrs = csv(str("OUTBOUND_ALLOW_PRIVATE_CIDRS") ?? "");
  try {
    parseCidrs(allowPrivateCidrs);
  } catch {
    problems.push(
      "OUTBOUND_ALLOW_PRIVATE_CIDRS: se espera una lista de CIDR (10.0.0.0/8, ::1/128)",
    );
  }
  if (
    str("PLAY_INTEGRITY_SERVICE_ACCOUNT_FILE") !== undefined &&
    str("PLAY_INTEGRITY_SERVICE_ACCOUNT_JSON") !== undefined
  ) {
    problems.push(
      "PLAY_INTEGRITY_SERVICE_ACCOUNT_FILE y PLAY_INTEGRITY_SERVICE_ACCOUNT_JSON: usar solo uno",
    );
  }
  const hibpApiUrl = (env.HIBP_API_URL as string).replace(/\/+$/, "");
  if (isProduction && !hibpApiUrl.startsWith("https:")) {
    problems.push("HIBP_API_URL debe ser https en producción");
  }

  const issuer = normalizeIssuer(str("ISSUER_URL"), isProduction, problems);
  const loginUiUrl = normalizeLoginUiUrl(str("LOGIN_UI_URL"), isProduction, problems);
  if (env.OTEL_ENABLED === true && str("OTEL_EXPORTER_OTLP_ENDPOINT") === undefined) {
    problems.push("OTEL_ENABLED requiere OTEL_EXPORTER_OTLP_ENDPOINT");
  }
  const adminConsoleUrl = normalizeAdminConsoleUrl(
    str("ADMIN_CONSOLE_URL"),
    isProduction,
    problems,
  );
  const mfa = buildMfaConfig(env, loginUiUrl, str, problems);
  const notifications = buildNotificationsConfig(env, str, problems);
  const ui = buildUiConfig(env, problems);
  if (problems.length > 0) throw new ConfigError(problems);

  return {
    nodeEnv,
    isProduction,
    logLevel: env.LOG_LEVEL as AppConfig["logLevel"],
    issuer,
    databaseUrl: env.GUARDIAN_DATABASE_URL as string,
    redisUrl: str("GUARDIAN_REDIS_URL"),
    deprecatedEnvVars: deprecated,
    http: {
      host: env.HOST as string,
      port: env.PORT as number,
      bodyLimitBytes: env.BODY_LIMIT_BYTES as number,
      trustedProxies,
      corsAllowedOrigins,
      hsts: isProduction,
    },
    throttle: {
      ttlSeconds: env.THROTTLE_TTL_SECONDS as number,
      limit: env.THROTTLE_LIMIT as number,
      formLimit: env.FORM_THROTTLE_LIMIT as number,
    },
    masterKey: {
      provider,
      env: rootEnv,
      files,
      states: rootStates,
      kek: { env: kekEnv, files: kekFiles },
      bootstrap: env.GUARDIAN_MASTER_KEY_BOOTSTRAP as boolean,
      reloadSeconds: env.MASTER_KEY_RELOAD_SECONDS as number,
    },
    signing: {
      alg: env.SIGNING_ALG as SigningAlgorithm,
      rotationEnabled: env.SIGNING_ROTATION_ENABLED as boolean,
      rotationDays: env.SIGNING_KEY_ROTATION_DAYS as number,
      rotationCheckSeconds: env.SIGNING_ROTATION_CHECK_SECONDS as number,
      accessTokenMaxTtlSeconds: env.ACCESS_TOKEN_MAX_TTL_SECONDS as number,
      clockSkewSeconds: env.CLOCK_SKEW_SECONDS as number,
      jwksCacheSeconds: env.JWKS_CACHE_SECONDS as number,
    },
    honeypotField: env.AUTH_HONEYPOT_FIELD as string,
    oauth: {
      loginUiUrl,
      adminConsoleUrl,
      interactionTtlSeconds: env.INTERACTION_TTL_SECONDS as number,
      authCodeTtlSeconds: env.AUTH_CODE_TTL_SECONDS as number,
      deviceCodeTtlSeconds: env.DEVICE_CODE_TTL_SECONDS as number,
      devicePollIntervalSeconds: env.DEVICE_POLL_INTERVAL_SECONDS as number,
      parTtlSeconds: env.PAR_TTL_SECONDS as number,
      dpopMaxAgeSeconds: env.DPOP_MAX_AGE_SECONDS as number,
      clientAssertionMaxSeconds: env.CLIENT_ASSERTION_MAX_SECONDS as number,
      cookieSameSite: env.COOKIE_SAME_SITE as "Strict" | "Lax",
    },
    login: {
      maxFailedAttempts: env.LOGIN_MAX_FAILED_ATTEMPTS as number,
      lockoutSeconds: env.LOGIN_LOCKOUT_SECONDS as number,
      lockoutMaxSeconds: env.LOGIN_LOCKOUT_MAX_SECONDS as number,
      ipMaxFailedAttempts: env.LOGIN_IP_MAX_FAILED_ATTEMPTS as number,
      ipLockoutSeconds: env.LOGIN_IP_LOCKOUT_SECONDS as number,
      ipLockoutMaxSeconds: env.LOGIN_IP_LOCKOUT_MAX_SECONDS as number,
      ipWindowSeconds: env.LOGIN_IP_WINDOW_SECONDS as number,
    },
    password: {
      maxAgeDays: env.PASSWORD_MAX_AGE_DAYS as number,
      expiryWarningDays: env.PASSWORD_EXPIRY_WARNING_DAYS as number,
      hibpEnabled: env.HIBP_ENABLED as boolean,
      hibpApiUrl,
      legacyHashMaxConcurrency: env.LEGACY_HASH_MAX_CONCURRENCY as number,
      legacyHashMaxWaitMs: env.LEGACY_HASH_MAX_WAIT_MS as number,
    },
    userTokens: {
      emailVerificationTtlSeconds: env.EMAIL_VERIFICATION_TTL_SECONDS as number,
      passwordResetTtlSeconds: env.PASSWORD_RESET_TTL_SECONDS as number,
    },
    sso: { enabled: env.SSO_ENABLED as boolean, ttlSeconds: env.SSO_TTL_SECONDS as number },
    purge: {
      enabled: env.PURGE_ENABLED as boolean,
      intervalSeconds: env.PURGE_INTERVAL_SECONDS as number,
      refreshRetentionSeconds: env.PURGE_REFRESH_RETENTION_SECONDS as number,
    },
    webhooks: {
      dispatchEnabled: env.WEBHOOKS_DISPATCH_ENABLED as boolean,
      dispatchIntervalMs: env.WEBHOOKS_DISPATCH_INTERVAL_MS as number,
      dispatchBatch: env.WEBHOOKS_DISPATCH_BATCH as number,
      retentionDays: env.WEBHOOKS_RETENTION_DAYS as number,
    },
    dataAudit: {
      retentionDays: env.GUARDIAN_DATA_AUDIT_RETENTION_DAYS as number,
      anchorEnabled: env.GUARDIAN_DATA_AUDIT_ANCHOR_ENABLED as boolean,
      anchorIntervalSeconds: env.GUARDIAN_DATA_AUDIT_ANCHOR_INTERVAL_SECONDS as number,
    },
    attestation: {
      playServiceAccountFile: str("PLAY_INTEGRITY_SERVICE_ACCOUNT_FILE"),
      playServiceAccountJson: str("PLAY_INTEGRITY_SERVICE_ACCOUNT_JSON"),
      tokenTtlSeconds: env.APP_ATTESTATION_TOKEN_TTL_SECONDS as number,
      ipRateLimit: env.APP_ATTESTATION_IP_RATE_LIMIT as number,
      clientRateLimit: env.APP_ATTESTATION_CLIENT_RATE_LIMIT as number,
      clientFailureLimit: env.APP_ATTESTATION_CLIENT_FAILURE_LIMIT as number,
    },
    outbound: {
      allowedHosts: outboundHosts,
      allowPrivateCidrs,
      timeoutMs: env.OUTBOUND_TIMEOUT_MS as number,
      maxResponseBytes: env.OUTBOUND_MAX_RESPONSE_BYTES as number,
      breakerFailures: env.OUTBOUND_BREAKER_FAILURES as number,
      breakerCooldownSeconds: env.OUTBOUND_BREAKER_COOLDOWN_SECONDS as number,
    },
    adminApi: { audience: str("ADMIN_API_AUDIENCE") ?? `${issuer}/v1/admin` },
    selfApi: { audience: str("SELF_API_AUDIENCE") ?? `${issuer}/v1/me` },
    clientApi: {
      audience: str("CLIENT_API_AUDIENCE") ?? `${issuer}/v1/client`,
      grsSkewSeconds: env.GRS_SKEW_SECONDS as number,
      cacheSeconds: env.CLIENT_CACHE_SECONDS as number,
      apiKeyPrefix: env.API_KEY_PREFIX as string,
      apiKeyEnv: env.API_KEY_ENV as string,
      sseHeartbeatSeconds: env.SSE_HEARTBEAT_SECONDS as number,
      eventRetentionSeconds: env.CREDENTIAL_EVENT_RETENTION_SECONDS as number,
    },
    branding: { fontOrigins },
    mapping: { allowedClaims: mappedClaims },
    mfa,
    captcha: buildCaptchaConfig(env),
    notifications,
    makerChecker: {
      enabled: env.MAKER_CHECKER_ENABLED as boolean,
      ttlSeconds: env.MAKER_CHECKER_TTL_SECONDS as number,
    },
    telemetry: {
      enabled: env.OTEL_ENABLED as boolean,
      serviceName: env.OTEL_SERVICE_NAME as string,
      otlpEndpoint: str("OTEL_EXPORTER_OTLP_ENDPOINT"),
    },
    ui,
    startup: buildStartupConfig(env, str),
  };
}
