// Despliegue en un solo servicio (oleada 18d). Patrón: fragmento del esquema Joi + constructor de las
// secciones tipadas `ui` y `startup`, separados de env.schema.ts. Todo APAGADO por defecto: sin estas
// variables el auth-server se comporta exactamente como en el despliegue de varias imágenes.
// Función pura: recibe el entorno ya validado, nunca lee `process.env`.
import Joi from "joi";
import type { StartupConfig, UiConfig } from "./app-config";

type Env = Readonly<Record<string, unknown>>;

export const standaloneKeys = {
  // El auth-server sirve también las UIs compiladas (login-ui y admin-console) desde UI_STATIC_DIR.
  SERVE_UI: Joi.boolean().default(false),
  UI_STATIC_DIR: Joi.string().max(512).default("/app/ui"),
  // Mismas variables y reglas que la CSP de nginx (deploy/docker/nginx/guardian-csp.envsh).
  GUARDIAN_CSP_FONT_ORIGINS: Joi.string().allow("").default(""),
  GUARDIAN_CSP_STYLE_ORIGINS: Joi.string().allow("").default(""),
  GUARDIAN_CSP_IMG_ORIGINS: Joi.string().allow("").default(""),
  // Tareas de arranque (opt-in): migraciones con lock y seed. En producción con varias réplicas conviene
  // el Job de migración aparte.
  MIGRATE_ON_START: Joi.boolean().default(false),
  MIGRATE_DATABASE_URL: Joi.string()
    .uri({ scheme: ["postgres", "postgresql"] })
    .allow(""),
  MIGRATE_TIMEOUT_SECONDS: Joi.number().integer().min(30).max(1800).default(300),
  MIGRATE_PRISMA_CLI: Joi.string().max(512).allow(""),
  MIGRATE_SCHEMA_PATH: Joi.string().max(512).allow(""),
  SEED_ON_START: Joi.boolean().default(false),
};

/** Mismo formato que `guardian-csp.envsh`: solo `https://host[:puerto]` exacto, hasta 20 entradas. */
const CSP_ORIGIN = /^https:\/\/[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:[0-9]{1,5})?$/;
const MAX_CSP_ORIGINS = 20;

function cspOrigins(name: string, raw: unknown, problems: string[]): readonly string[] {
  const list = typeof raw === "string" ? raw.split(/[\s,]+/).filter((s) => s !== "") : [];
  if (list.length > MAX_CSP_ORIGINS) {
    problems.push(`${name}: admite hasta ${String(MAX_CSP_ORIGINS)} orígenes`);
    return [];
  }
  if (!list.every((o) => CSP_ORIGIN.test(o))) {
    problems.push(`${name}: solo https://host[:puerto], sin comodines ni rutas`);
    return [];
  }
  return list;
}

export function buildUiConfig(env: Env, problems: string[]): UiConfig {
  return {
    enabled: env.SERVE_UI === true,
    dir: env.UI_STATIC_DIR as string,
    fontOrigins: cspOrigins("GUARDIAN_CSP_FONT_ORIGINS", env.GUARDIAN_CSP_FONT_ORIGINS, problems),
    styleOrigins: cspOrigins(
      "GUARDIAN_CSP_STYLE_ORIGINS",
      env.GUARDIAN_CSP_STYLE_ORIGINS,
      problems,
    ),
    imgOrigins: cspOrigins("GUARDIAN_CSP_IMG_ORIGINS", env.GUARDIAN_CSP_IMG_ORIGINS, problems),
  };
}

export function buildStartupConfig(
  env: Env,
  str: (key: string) => string | undefined,
): StartupConfig {
  return {
    migrateOnStart: env.MIGRATE_ON_START === true,
    migrateDatabaseUrl: str("MIGRATE_DATABASE_URL"),
    migrateTimeoutSeconds: env.MIGRATE_TIMEOUT_SECONDS as number,
    prismaCli: str("MIGRATE_PRISMA_CLI"),
    schemaPath: str("MIGRATE_SCHEMA_PATH"),
    seedOnStart: env.SEED_ON_START === true,
  };
}
