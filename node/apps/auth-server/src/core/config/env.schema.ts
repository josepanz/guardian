// Validación de entorno con Joi. Patrón: fail-fast en el borde — se valida y se tipa una sola vez
// al arrancar; todo valor tiene un default seguro o la validación falla (fallo cerrado).
// Esta función es pura: recibe un registro, nunca lee `process.env` (eso vive en load-config.ts).
import { isIP } from "node:net";
import { assertOriginAllowlist } from "@josepanz/guardian-core";
import Joi from "joi";
import type { AppConfig, MasterKeyProviderName, NodeEnv, SigningAlgorithm } from "./app-config";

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
  DATABASE_URL: Joi.string()
    .uri({ scheme: ["postgres", "postgresql"] })
    .required(),
  REDIS_URL: Joi.string()
    .uri({ scheme: ["redis", "rediss"] })
    .allow(""),
  BODY_LIMIT_BYTES: Joi.number().integer().min(1024).max(10_485_760).default(102_400),
  TRUSTED_PROXIES: Joi.string().allow("").default(""),
  CORS_ALLOWED_ORIGINS: Joi.string().allow("").default(""),
  THROTTLE_TTL_SECONDS: Joi.number().integer().min(1).max(3600).default(60),
  THROTTLE_LIMIT: Joi.number().integer().min(1).max(100_000).default(120),
  MASTER_KEY_PROVIDER: Joi.string().valid("env", "file", "pkcs11").default("env"),
  MASTER_KEY_ALLOW_ENV_IN_PRODUCTION: Joi.boolean().default(false),
  MASTER_KEY_FILES: Joi.string().allow("").default(""),
  GUARDIAN_ROOT_STATES: Joi.string().allow(""),
  SIGNING_ALG: Joi.string().valid("ES256", "RS256").default("ES256"),
  SIGNING_ROTATION_ENABLED: Joi.boolean().default(true),
  SIGNING_KEY_ROTATION_DAYS: Joi.number().integer().min(1).max(365).default(30),
  SIGNING_ROTATION_CHECK_SECONDS: Joi.number().integer().min(60).max(86_400).default(3600),
  ACCESS_TOKEN_MAX_TTL_SECONDS: Joi.number().integer().min(300).max(900).default(900),
  CLOCK_SKEW_SECONDS: Joi.number().integer().min(0).max(300).default(60),
  JWKS_CACHE_SECONDS: Joi.number().integer().min(0).max(86_400).default(300),
  OTEL_ENABLED: Joi.boolean().default(false),
  OTEL_SERVICE_NAME: Joi.string().default("guardian-auth-server"),
  OTEL_EXPORTER_OTLP_ENDPOINT: Joi.string()
    .uri({ scheme: ["http", "https"] })
    .allow(""),
})
  .pattern(ROOT_VAR, rootsPattern)
  .unknown(true);

/** Variables que la validación conoce (sin las `GUARDIAN_ROOT_V<n>`, que son un patrón). */
export const KNOWN_ENV_VARS: readonly string[] = describedKeys();

function describedKeys(): string[] {
  const described: unknown = schema.describe();
  if (typeof described !== "object" || described === null) return [];
  const keys: unknown = Reflect.get(described, "keys");
  return typeof keys === "object" && keys !== null ? Object.keys(keys) : [];
}

function parseFiles(raw: string, problems: string[]): Record<number, string> {
  const files: Record<number, string> = {};
  for (const pair of csv(raw)) {
    const sep = pair.indexOf(":");
    const version = Number(pair.slice(0, sep));
    const path = pair.slice(sep + 1);
    if (sep < 1 || !Number.isInteger(version) || version < 1 || path === "") {
      problems.push("MASTER_KEY_FILES: formato esperado `1:/ruta,2:/ruta`");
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

/** Valida y tipa el entorno. Lanza `ConfigError` con las variables inválidas (sin valores). */
export function parseEnv(raw: RawEnv): AppConfig {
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

  const trustedProxies = csv(str("TRUSTED_PROXIES") ?? "");
  if (!trustedProxies.every(validCidrOrIp)) problems.push("TRUSTED_PROXIES: IP o CIDR inválido");

  const corsAllowedOrigins = csv(str("CORS_ALLOWED_ORIGINS") ?? "");
  try {
    assertOriginAllowlist(corsAllowedOrigins);
  } catch {
    problems.push("CORS_ALLOWED_ORIGINS: origen inválido (esquema://host[:puerto], sin path)");
  }

  const rootEnv: Record<string, string | undefined> = {};
  for (const [name, v] of Object.entries(env)) {
    if (ROOT_VAR.test(name) && typeof v === "string") rootEnv[name] = v;
  }
  const rootStates = str("GUARDIAN_ROOT_STATES");
  if (rootStates !== undefined) rootEnv.GUARDIAN_ROOT_STATES = rootStates;

  const files = parseFiles(str("MASTER_KEY_FILES") ?? "", problems);
  if (provider === "env" && Object.keys(rootEnv).every((k) => !k.startsWith(ROOT_VAR_PREFIX))) {
    problems.push("MASTER_KEY_PROVIDER=env requiere al menos una GUARDIAN_ROOT_V<n>");
  }
  if (provider === "file" && Object.keys(files).length === 0) {
    problems.push("MASTER_KEY_PROVIDER=file requiere MASTER_KEY_FILES");
  }
  if (provider === "env" && isProduction && env.MASTER_KEY_ALLOW_ENV_IN_PRODUCTION !== true) {
    problems.push("MASTER_KEY_PROVIDER=env no se permite en producción");
  }

  const issuer = normalizeIssuer(str("ISSUER_URL"), isProduction, problems);
  if (env.OTEL_ENABLED === true && str("OTEL_EXPORTER_OTLP_ENDPOINT") === undefined) {
    problems.push("OTEL_ENABLED requiere OTEL_EXPORTER_OTLP_ENDPOINT");
  }
  if (problems.length > 0) throw new ConfigError(problems);

  return {
    nodeEnv,
    isProduction,
    logLevel: env.LOG_LEVEL as AppConfig["logLevel"],
    issuer,
    databaseUrl: env.DATABASE_URL as string,
    redisUrl: str("REDIS_URL"),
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
    },
    masterKey: { provider, env: rootEnv, files, states: rootStates },
    signing: {
      alg: env.SIGNING_ALG as SigningAlgorithm,
      rotationEnabled: env.SIGNING_ROTATION_ENABLED as boolean,
      rotationDays: env.SIGNING_KEY_ROTATION_DAYS as number,
      rotationCheckSeconds: env.SIGNING_ROTATION_CHECK_SECONDS as number,
      accessTokenMaxTtlSeconds: env.ACCESS_TOKEN_MAX_TTL_SECONDS as number,
      clockSkewSeconds: env.CLOCK_SKEW_SECONDS as number,
      jwksCacheSeconds: env.JWKS_CACHE_SECONDS as number,
    },
    telemetry: {
      enabled: env.OTEL_ENABLED as boolean,
      serviceName: env.OTEL_SERVICE_NAME as string,
      otlpEndpoint: str("OTEL_EXPORTER_OTLP_ENDPOINT"),
    },
  };
}
