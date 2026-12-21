// `federationSources` del seed.json (oleada 19c): fuentes de login con Google o Apple declarativas.
// Patrón: parseo puro (razones por nombre de campo, nunca valores) + aplicación idempotente dentro de
// la transacción del seed:
//  - SIN secretos en el archivo: el client secret de Google o la clave `.p8` de Apple vienen de una
//    variable de entorno (`secretEnv`) o de un archivo montado (`secretFile`); si el secreto no está
//    disponible la fuente se OMITE y se informa su nombre (el seed de ejemplo corre sin proveedores);
//  - solo CREA: una fuente con el mismo (tenant, tipo, nombre) no se toca ni se rota; con borrado
//    lógico no se resucita;
//  - la validación de `config` es la de la API de administración (`providerConfigProblems`).
import type { Prisma } from "@prisma/client";
import type { RawEnv } from "../core/config";
import { parseApplePrivateKey } from "../modules/federation/apple-client-secret";
import {
  FEDERATION_PRESETS,
  applyPreset,
  isFederationProvider,
  providerConfigProblems,
  type FederationProvider,
} from "../modules/federation/federation-provider";

type Tx = Prisma.TransactionClient;
type Reader = (path: string) => string;

export interface FederationSourceSeed {
  readonly name: string;
  readonly preset: FederationProvider;
  readonly config: Record<string, unknown>;
  readonly enabled: boolean;
  /** `undefined` = el secreto no está disponible: la fuente se omite. */
  readonly secret: string | undefined;
}

export interface FederationSeedReport {
  readonly created: number;
  readonly unchanged: number;
  /** Nombres de las fuentes omitidas por no tener secreto disponible. */
  readonly skipped: readonly string[];
}

const MAX_SOURCES = 10;
const ENV_NAME = /^[A-Z][A-Z0-9_]{0,63}$/;

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

export function readSecret(
  item: Record<string, unknown>,
  env: RawEnv,
  read: Reader,
  at: string,
  problems: string[],
): string | undefined {
  const { secretEnv, secretFile } = item;
  if (secretEnv !== undefined && secretFile !== undefined) {
    problems.push(`${at}: usar secretEnv o secretFile, no los dos`);
    return undefined;
  }
  if (secretEnv !== undefined) {
    if (typeof secretEnv !== "string" || !ENV_NAME.test(secretEnv)) {
      problems.push(`${at}.secretEnv: nombre de variable inválido`);
      return undefined;
    }
    const v = env[secretEnv];
    return typeof v === "string" && v !== "" ? v : undefined;
  }
  if (secretFile !== undefined) {
    if (typeof secretFile !== "string" || secretFile === "") {
      problems.push(`${at}.secretFile: ruta inválida`);
      return undefined;
    }
    try {
      const text = read(secretFile);
      return text.trim() === "" ? undefined : text.replace(/\r?\n$/, "");
    } catch {
      return undefined; // archivo ausente: la fuente se omite
    }
  }
  return undefined;
}

export function parseFederationSources(
  raw: unknown,
  env: RawEnv,
  read: Reader,
  problems: string[],
): FederationSourceSeed[] {
  if (raw === undefined) return [];
  if (!Array.isArray(raw) || raw.length > MAX_SOURCES) {
    problems.push(`federationSources: debe ser una lista de hasta ${String(MAX_SOURCES)} fuentes`);
    return [];
  }
  const out: FederationSourceSeed[] = [];
  const seen = new Set<string>();
  (raw as unknown[]).forEach((item, i) => {
    const at = `federationSources[${String(i)}]`;
    if (!isRecord(item)) {
      problems.push(`${at}: debe ser un objeto`);
      return;
    }
    const before = problems.length;
    const preset = item.preset;
    if (!isFederationProvider(preset)) problems.push(`${at}.preset: google o apple`);
    const name = typeof item.name === "string" ? item.name.trim() : FEDERATION_NAME(preset);
    if (name === "" || name.length > 64) problems.push(`${at}.name: 1 a 64 caracteres`);
    if (item.config !== undefined && !isRecord(item.config)) problems.push(`${at}.config: objeto`);
    if (item.enabled !== undefined && typeof item.enabled !== "boolean") {
      problems.push(`${at}.enabled: booleano`);
    }
    if (seen.has(name)) problems.push(`${at}.name: repetido`);
    seen.add(name);
    const secret = readSecret(item, env, read, at, problems);
    if (problems.length > before || !isFederationProvider(preset)) return;
    const config = applyPreset(preset, isRecord(item.config) ? item.config : {});
    for (const p of providerConfigProblems(config, true)) problems.push(`${at}.${p}`);
    for (const f of FEDERATION_PRESETS[preset].fields) {
      if (f.required && f.kind === "text" && typeof config[f.key] !== "string") {
        problems.push(`${at}.config.${f.key}`);
      }
    }
    if (preset === "apple" && secret !== undefined && parseApplePrivateKey(secret) === undefined) {
      problems.push(`${at}: la clave .p8 no es una EC P-256 válida`);
    }
    if (problems.length > before) return;
    out.push({
      name,
      preset,
      config,
      enabled: item.enabled !== false,
      secret,
    });
  });
  return out;
}

function FEDERATION_NAME(preset: unknown): string {
  return isFederationProvider(preset) ? FEDERATION_PRESETS[preset].name : "";
}

export interface FederationSeedDeps {
  /** Cifra el secreto con GEE-1 (`SourceSecretService.seal`). */
  readonly seal: (recordId: string, secret: string) => string;
}

export async function applyFederationSources(
  tx: Tx,
  tenantId: string,
  seeds: readonly FederationSourceSeed[],
  deps: FederationSeedDeps,
  newId: () => string,
): Promise<FederationSeedReport> {
  let created = 0;
  let unchanged = 0;
  const skipped: string[] = [];
  for (const seed of seeds) {
    const found = await tx.identitySource.findFirst({
      where: { tenantId, kind: "oidc_federation", name: seed.name },
    });
    if (found !== null) {
      unchanged += 1; // existe (incluso con borrado lógico: no se resucita)
      continue;
    }
    if (seed.secret === undefined) {
      skipped.push(seed.name);
      continue;
    }
    const id = newId();
    await tx.identitySource.create({
      data: {
        id,
        tenantId,
        kind: "oidc_federation",
        name: seed.name,
        enabled: seed.enabled,
        priority: 50,
        config: JSON.parse(JSON.stringify(seed.config)) as Prisma.InputJsonObject,
        secretCiphertext: deps.seal(id, seed.secret),
      },
    });
    created += 1;
  }
  return { created, unchanged, skipped };
}
