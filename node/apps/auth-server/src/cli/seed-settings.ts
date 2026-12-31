// Parámetros de la CLI `guardian-seed`. Patrón: resolución pura entorno/archivo -> plan validado, sin
// acceso a la base (se prueba sin conexión). Reglas:
//  - no hay contraseña por defecto, ni en desarrollo: sin contraseña explícita la CLI falla cerrado;
//  - la contraseña viene de una variable o, mejor, de un archivo montado (`..._FILE`); nunca de un
//    argumento de línea de comandos (se vería en `ps` y en el historial);
//  - en producción exige confirmación explícita: `GUARDIAN_SEED_CONFIRM` (o `--confirm`) debe ser
//    EXACTAMENTE el slug del tenant de plataforma, para que un Job apuntado a la base equivocada no
//    siembre nada por accidente;
//  - los problemas se informan como nombres de variable, nunca con sus valores.
import { readFileSync } from "node:fs";
import type { RawEnv } from "../core/config";
import { type CaptchaSiteSeed, parseCaptchaSites } from "./seed-captcha";
import { type ClientMfaPolicy } from "../modules/mfa/mfa-policy";
import { parseClientMfaSeed } from "./seed-clients";
import { parseFederationSources, type FederationSourceSeed } from "./seed-federation";
import { parseLegalDocuments, type LegalDocumentSeed } from "./seed-legal";
import { parseOAuthClients, type OAuthClientSeed } from "./seed-oauth-clients";
import { parseResources, type ResourceSeed } from "./seed-resources";

export const DEV_DEFAULT_ADMIN_PASSWORD = "ChangeMe-dev-only-0001";
export const MIN_PASSWORD_LENGTH = 12;
export const MAX_PASSWORD_LENGTH = 128;
const SLUG = /^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$/;
const EMAIL = /^[^\s@]{1,64}@[^\s@]{1,255}$/;
const MAX_FILE_BYTES = 512 * 1024;
/** Iguales a los del servidor (`PrismaService`): el seed solo los amplía si se piden. */
export const DEFAULT_SEED_TX_TIMEOUT_MS = 10_000;
export const DEFAULT_SEED_TX_MAX_WAIT_MS = 5_000;
export const MAX_SEED_TX_MS = 600_000;

export interface SeedPlan {
  readonly tenant: { readonly slug: string; readonly name: string };
  readonly admin: {
    readonly email: string;
    readonly displayName: string;
    readonly password: string;
  };
  readonly production: boolean;
  /** Plazos de la transacción del seed (`GUARDIAN_SEED_TX_TIMEOUT_MS` y `..._MAX_WAIT_MS`). */
  readonly transaction: { readonly timeout: number; readonly maxWait: number };
  /** Sitios de captcha declarados en el seed.json (`captchaSites`); vacío si no hay. */
  readonly captchaSites: readonly CaptchaSiteSeed[];
  /** Política MFA por cliente BFF (`clientMfa` del seed.json); vacío si no hay. */
  readonly clientMfa: Readonly<Record<string, ClientMfaPolicy>>;
  /** Recursos (APIs) del integrador con su catálogo de permisos y roles (`resources`); vacío si no hay. */
  readonly resources: readonly ResourceSeed[];
  /** Documentos legales iniciales (`legalDocuments`); vacío si no hay. */
  readonly legalDocuments: readonly LegalDocumentSeed[];
  /** Fuentes de login con Google/Apple (`federationSources`); vacío si no hay. */
  readonly federationSources: readonly FederationSourceSeed[];
  /** Clientes OAuth genéricos de ejemplo (`oauthClients`); vacío si no hay. */
  readonly oauthClients: readonly OAuthClientSeed[];
  /** Archivo donde van las secretas de los sitios nuevos (`GUARDIAN_SEED_SECRETS_OUT`). */
  readonly secretsOut: string | undefined;
}

export class SeedConfigError extends Error {
  constructor(readonly problems: readonly string[]) {
    super(`Configuración del seed inválida: ${problems.join("; ")}`);
    this.name = "SeedConfigError";
  }
}

export interface SeedArgs {
  readonly file?: string | undefined;
  readonly confirm?: string | undefined;
  readonly secretsOut?: string | undefined;
  readonly dryRun: boolean;
}

/** `--file <ruta>`, `--confirm <slug>`, `--secrets-out <ruta>` y `--dry-run`; cualquier otra cosa es un error de uso. */
export function parseSeedArgs(argv: readonly string[]): SeedArgs | undefined {
  let file: string | undefined;
  let confirm: string | undefined;
  let secretsOut: string | undefined;
  let dryRun = false;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--dry-run") dryRun = true;
    else if (arg === "--file" || arg === "--confirm" || arg === "--secrets-out") {
      const value = argv[++i];
      if (value === undefined || value === "" || value.startsWith("--")) return undefined;
      if (arg === "--file") file = value;
      else if (arg === "--confirm") confirm = value;
      else secretsOut = value;
    } else return undefined;
  }
  return { file, confirm, secretsOut, dryRun };
}

/**
 * Modo dry-run efectivo: `--dry-run` O `GUARDIAN_SEED_DRY_RUN=true` (cualquiera de los dos lo
 * activa; la variable no puede apagar la bandera). La variable sirve donde no hay forma fiable de
 * pasar argumentos (PaaS sin shell). Un valor distinto de `true`/`false` es un error de uso
 * (`undefined`): ante la duda no se aplica nada.
 */
export function resolveSeedDryRun(env: RawEnv, args: SeedArgs): boolean | undefined {
  const raw = trimmed(env.GUARDIAN_SEED_DRY_RUN)?.toLowerCase();
  if (raw !== undefined && raw !== "true" && raw !== "false") return undefined;
  return args.dryRun || raw === "true";
}

type Reader = (path: string) => string;

const readText: Reader = (path) => {
  const text = readFileSync(path, "utf8");
  if (Buffer.byteLength(text) > MAX_FILE_BYTES) throw new Error("demasiado grande");
  return text;
};

const trimmed = (v: string | undefined): string | undefined => {
  const t = v?.trim();
  return t === undefined || t === "" ? undefined : t;
};

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

const str = (o: Record<string, unknown> | undefined, k: string): string | undefined => {
  const v = o?.[k];
  return typeof v === "string" ? trimmed(v) : undefined;
};

/**
 * Archivo JSON opcional: `{ "tenant": { "slug", "name" }, "admin": { "email", "displayName",
 * "password" | "passwordFile" },
 * "captchaSites": [ { "tenant", "name", "allowedHosts", "status", "config" } ],
 * "clientMfa": { "guardian-console": { "mode": "required", "allowedFactors": ["totp"] } },
 * "resources": [ { "identifier", "name", "permissions": ["orders:read", { "key", "description" }],
 * "roles": { "orders-admin": ["orders:read"] } } ],
 * "legalDocuments": [ { "type": "terms", "required": true, "content": { "es": { "url": "https://example.com/terminos" } } } ],
 * "federationSources": [ { "preset": "google", "name", "config": { "clientId" }, "secretEnv" | "secretFile" } ],
 * "oauthClients": [ { "kind": "web" | "spa" | "native" | "m2m", "clientId", "redirectUris", "secretEnv" | "secretFile" } ] }`. Las variables de entorno, si están, tienen precedencia.
 */
function loadFile(path: string | undefined, read: Reader, problems: string[], optional = false) {
  if (path === undefined)
    return {
      tenant: undefined,
      admin: undefined,
      captchaSites: undefined,
      clientMfa: undefined,
      resources: undefined,
      legalDocuments: undefined,
      federationSources: undefined,
      oauthClients: undefined,
    };
  try {
    const doc: unknown = JSON.parse(read(path));
    if (!isRecord(doc)) throw new Error("no es un objeto");
    const tenant = isRecord(doc.tenant) ? doc.tenant : undefined;
    const admin = isRecord(doc.admin) ? doc.admin : undefined;
    return {
      tenant,
      admin,
      captchaSites: doc.captchaSites,
      clientMfa: doc.clientMfa,
      resources: doc.resources,
      legalDocuments: doc.legalDocuments,
      federationSources: doc.federationSources,
      oauthClients: doc.oauthClients,
    };
  } catch (e) {
    // Con GUARDIAN_SEED_FILE_OPTIONAL=true un archivo ausente equivale a no tener archivo (Job de k8s con
    // la clave `seed.json` opcional en el Secret). Un archivo presente pero inválido sigue siendo error.
    if (optional && (e as NodeJS.ErrnoException).code === "ENOENT") {
      return {
        tenant: undefined,
        admin: undefined,
        captchaSites: undefined,
        clientMfa: undefined,
        resources: undefined,
        legalDocuments: undefined,
        federationSources: undefined,
        oauthClients: undefined,
      };
    }
    problems.push("GUARDIAN_SEED_FILE: archivo ilegible o no es JSON válido");
    return {
      tenant: undefined,
      admin: undefined,
      captchaSites: undefined,
      clientMfa: undefined,
      resources: undefined,
      federationSources: undefined,
      oauthClients: undefined,
    };
  }
}

function secretFrom(
  inline: string | undefined,
  file: string | undefined,
  read: Reader,
  name: string,
  problems: string[],
): string | undefined {
  if (inline !== undefined && file !== undefined) {
    problems.push(`${name}: usar la variable o el archivo, no los dos`);
    return undefined;
  }
  if (file === undefined) return inline;
  try {
    // El archivo de un Secret suele terminar en salto de línea: solo se quita ese fin de línea.
    return read(file).replace(/\r?\n$/, "");
  } catch {
    problems.push(`${name}_FILE: archivo ilegible`);
    return undefined;
  }
}

/** Entero de milisegundos entre 1 y `MAX_SEED_TX_MS`; vacío o ausente toma `fallback`. */
function millis(env: RawEnv, name: string, fallback: number, problems: string[]): number {
  const raw = trimmed(env[name]);
  if (raw === undefined) return fallback;
  const value = /^\d+$/.test(raw) ? Number(raw) : 0;
  if (value < 1 || value > MAX_SEED_TX_MS) {
    problems.push(`${name}: entero entre 1 y ${String(MAX_SEED_TX_MS)} (milisegundos)`);
    return fallback;
  }
  return value;
}

export function resolveSeedPlan(env: RawEnv, args: SeedArgs, read: Reader = readText): SeedPlan {
  const problems: string[] = [];
  const production = env.NODE_ENV === "production";
  const filePath = args.file ?? trimmed(env.GUARDIAN_SEED_FILE);
  const file = loadFile(
    filePath,
    read,
    problems,
    args.file === undefined && env.GUARDIAN_SEED_FILE_OPTIONAL === "true",
  );

  const slug = trimmed(env.GUARDIAN_SEED_TENANT_SLUG) ?? str(file.tenant, "slug") ?? "platform";
  const name = trimmed(env.GUARDIAN_SEED_TENANT_NAME) ?? str(file.tenant, "name") ?? "Platform";
  if (!SLUG.test(slug)) problems.push("GUARDIAN_SEED_TENANT_SLUG: slug inválido");
  if (name.length > 120) problems.push("GUARDIAN_SEED_TENANT_NAME: demasiado largo");

  const email = (trimmed(env.GUARDIAN_SEED_ADMIN_EMAIL) ?? str(file.admin, "email"))?.toLowerCase();
  if (email === undefined) problems.push("GUARDIAN_SEED_ADMIN_EMAIL: obligatoria");
  else if (!EMAIL.test(email)) problems.push("GUARDIAN_SEED_ADMIN_EMAIL: email inválido");
  const displayName =
    trimmed(env.GUARDIAN_SEED_ADMIN_NAME) ?? str(file.admin, "displayName") ?? "Admin";

  const fileSecret = str(file.admin, "password");
  const fileSecretPath = str(file.admin, "passwordFile");
  const password =
    secretFrom(
      env.GUARDIAN_SEED_ADMIN_PASSWORD,
      trimmed(env.GUARDIAN_SEED_ADMIN_PASSWORD_FILE),
      read,
      "GUARDIAN_SEED_ADMIN_PASSWORD",
      problems,
    ) ?? secretFrom(fileSecret, fileSecretPath, read, "admin.password", problems);
  const passwordProblem = problems.some((p) => /password|PASSWORD/.test(p));
  if (password === undefined || password === "") {
    if (!passwordProblem) {
      problems.push("GUARDIAN_SEED_ADMIN_PASSWORD (o _FILE): obligatoria, sin valor por defecto");
    }
  } else if (password.length < MIN_PASSWORD_LENGTH || password.length > MAX_PASSWORD_LENGTH) {
    problems.push("GUARDIAN_SEED_ADMIN_PASSWORD: debe tener entre 12 y 128 caracteres");
  } else if (password === DEV_DEFAULT_ADMIN_PASSWORD) {
    problems.push("GUARDIAN_SEED_ADMIN_PASSWORD: no puede ser la contraseña de ejemplo");
  }

  const captchaSites = parseCaptchaSites(file.captchaSites, slug, problems);
  const clientMfa = parseClientMfaSeed(file.clientMfa, problems);
  const resources = parseResources(file.resources, problems);
  const legalDocuments = parseLegalDocuments(file.legalDocuments, problems);
  const federationSources = parseFederationSources(file.federationSources, env, read, problems);
  const oauthClients = parseOAuthClients(
    file.oauthClients,
    env,
    read,
    resources,
    production,
    problems,
  );
  const secretsOut = args.secretsOut ?? trimmed(env.GUARDIAN_SEED_SECRETS_OUT);
  const transaction = {
    timeout: millis(env, "GUARDIAN_SEED_TX_TIMEOUT_MS", DEFAULT_SEED_TX_TIMEOUT_MS, problems),
    maxWait: millis(env, "GUARDIAN_SEED_TX_MAX_WAIT_MS", DEFAULT_SEED_TX_MAX_WAIT_MS, problems),
  };

  if (production) {
    const confirm = args.confirm ?? trimmed(env.GUARDIAN_SEED_CONFIRM);
    if (confirm !== slug) {
      problems.push(
        "confirmación: en producción GUARDIAN_SEED_CONFIRM (o --confirm) debe ser el slug del tenant de plataforma",
      );
    }
  }
  if (problems.length > 0 || email === undefined || password === undefined) {
    throw new SeedConfigError(problems);
  }
  return {
    tenant: { slug, name },
    admin: { email, displayName, password },
    production,
    transaction,
    captchaSites,
    clientMfa,
    resources,
    legalDocuments,
    federationSources,
    oauthClients,
    secretsOut,
  };
}
