// Sitios de captcha declarativos del `guardian-seed` (GitOps). Patrón: reconciliación idempotente por
// clave natural (tenant, name), en DOS fases dentro de la transacción del seed:
//  1. planificar: se leen y validan TODOS los sitios (con la misma validación y semántica que el PATCH
//     de administración: `validateSiteConfigInput` con la config guardada como base) y se decide
//     crear / actualizar / sin cambios; un problema en cualquiera aborta sin haber escrito nada;
//  2. aplicar: solo se escribe lo que cambia (comparación canónica de lo almacenado), así `aud_version`
//     no se mueve si no hay diferencias.
//  - un sitio con borrado lógico NO se resucita (SITE_DELETED), igual que tenants y admins;
//  - la secreta de un sitio NUEVO va solo al archivo de secretos (0600), nunca a stdout ni al log; si
//    hay que crear un sitio y no hay destino, falla (exit 2) antes de escribir nada;
//  - resguardo del login propio (igual que la API): un sitio con login/register/reset exigidos debe admitir el
//    host de la login-ui (LOGIN_UI_URL) y no dibujar el proveedor en la página host;
//  - en sitios existentes no se rota nada (sitekey, secreta ni secreta de gateway);
//  - el resultado son estados y conteos: nunca respuestas, HMAC ni secretos.
import { chmodSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import type { Prisma } from "@prisma/client";
import type { CaptchaKeysService } from "../modules/captcha/captcha-keys.service";
import {
  normalizeAllowedHosts,
  newSiteKey,
  newSiteSecret,
} from "../modules/captcha/site-provisioning";
import {
  DEFAULT_CONFIG,
  loginUiGuardProblems,
  readSiteConfig,
  storableConfig,
  validateSiteConfigInput,
} from "../modules/captcha/site-config";
import { isRecord, type SiteConfig } from "../modules/captcha/captcha.types";

type Tx = Prisma.TransactionClient;

const SLUG = /^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$/;
const MAX_SITES = 100;
export const SITE_STATUSES = ["active", "suspended"] as const;
export type SeedSiteStatus = (typeof SITE_STATUSES)[number];

export interface CaptchaSiteSeed {
  readonly tenant: string;
  readonly name: string;
  readonly allowedHosts: readonly string[];
  readonly status?: SeedSiteStatus | undefined;
  /** Mismo esquema que el PATCH; ausente = en un sitio existente no se toca. */
  readonly config?: Record<string, unknown> | undefined;
}

export type SiteOutcome = "created" | "updated" | "unchanged";

export interface SiteReport {
  /** `<tenant>/<name>`. */
  readonly site: string;
  readonly outcome: SiteOutcome;
}

export interface CaptchaSeedReport {
  readonly created: number;
  readonly updated: number;
  readonly unchanged: number;
  readonly sites: readonly SiteReport[];
}

export interface CaptchaAuditEvent {
  readonly action: "create" | "update";
  readonly tenantId: string;
  readonly tenantPublicId: string;
  readonly sitePublicId: string;
}

export type SeedSecrets = Readonly<Record<string, { siteKey: string; secret: string }>>;

/** Destino de las secretas de los sitios nuevos. */
export interface SecretsSink {
  write(entries: SeedSecrets): void;
}

export type CaptchaKeys = Pick<CaptchaKeysService, "activeVersion" | "servicesFor" | "secretHash">;

/** Falta el destino de secretas o hay problemas de validación: exit 2 (nada se escribió). */
export class SeedCaptchaConfigError extends Error {
  constructor(readonly problems: readonly string[]) {
    super(`Sitios de captcha inválidos: ${problems.join("; ")}`);
    this.name = "SeedCaptchaConfigError";
  }
}

export class SeedCaptchaConflictError extends Error {
  constructor(readonly code: "SITE_DELETED" | "SITE_TENANT_NOT_FOUND" | "SITE_TENANT_DELETED") {
    super(code);
    this.name = "SeedCaptchaConflictError";
  }
}

// ----------------------------------------------------------------------------- parseo (puro)

/** `captchaSites` del seed.json -> lista tipada; los problemas se agregan a `problems`. */
export function parseCaptchaSites(
  raw: unknown,
  defaultTenant: string,
  problems: string[],
): CaptchaSiteSeed[] {
  if (raw === undefined) return [];
  if (!Array.isArray(raw) || raw.length > MAX_SITES) {
    problems.push(`captchaSites: debe ser una lista de hasta ${String(MAX_SITES)} sitios`);
    return [];
  }
  const out: CaptchaSiteSeed[] = [];
  const seen = new Set<string>();
  (raw as unknown[]).forEach((item, i) => {
    const at = `captchaSites[${String(i)}]`;
    if (!isRecord(item)) {
      problems.push(`${at}: debe ser un objeto`);
      return;
    }
    const before = problems.length;
    const tenant =
      item.tenant === undefined
        ? defaultTenant
        : typeof item.tenant === "string"
          ? item.tenant.trim()
          : "";
    if (!SLUG.test(tenant)) problems.push(`${at}.tenant: slug inválido`);
    const name = typeof item.name === "string" ? item.name : "";
    if (name.trim().length === 0 || name.length > 100) {
      problems.push(`${at}.name: obligatorio (1 a 100 caracteres)`);
    }
    const hostsRaw = item.allowedHosts;
    const hosts =
      Array.isArray(hostsRaw) &&
      hostsRaw.length <= 50 &&
      (hostsRaw as unknown[]).every((h): h is string => typeof h === "string")
        ? normalizeAllowedHosts(hostsRaw as string[])
        : undefined;
    if (hosts === undefined) problems.push(`${at}.allowedHosts: lista de 1 a 50 hostnames válidos`);
    const status = item.status;
    if (status !== undefined && !SITE_STATUSES.some((s) => s === status)) {
      problems.push(`${at}.status: debe ser active o suspended`);
    }
    if (item.config !== undefined && !isRecord(item.config)) {
      problems.push(`${at}.config: config.object`);
    }
    const key = `${tenant}/${name}`;
    if (seen.has(key)) problems.push(`${at}: (tenant, name) repetido`);
    seen.add(key);
    if (problems.length > before || hosts === undefined) return;
    out.push({
      tenant,
      name,
      allowedHosts: hosts,
      ...(status === undefined ? {} : { status: status as SeedSiteStatus }),
      ...(isRecord(item.config) ? { config: item.config } : {}),
    });
  });
  return out;
}

// ----------------------------------------------------------------------------- comparación canónica

/** JSON con claves ordenadas: dos configs equivalentes dan el mismo texto. */
export function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${(value as unknown[]).map(canonical).join(",")}]`;
  if (value !== null && typeof value === "object") {
    const o = value as Record<string, unknown>;
    return `{${Object.keys(o)
      .filter((k) => o[k] !== undefined)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonical(o[k])}`)
      .join(",")}}`;
  }
  // JSON.stringify devuelve undefined para undefined o funciones aunque el tipo diga string.
  const text = JSON.stringify(value) as string | undefined;
  return text ?? "null";
}

const sameHosts = (a: readonly string[], b: readonly string[]): boolean =>
  canonical([...a].sort()) === canonical([...b].sort());

// ----------------------------------------------------------------------------- reconciliación

type Plan =
  | {
      readonly kind: "create";
      readonly seed: CaptchaSiteSeed;
      readonly tenant: { id: string; publicId: string } | undefined;
    }
  | {
      readonly kind: "update";
      readonly seed: CaptchaSiteSeed;
      readonly tenant: { id: string; publicId: string };
      readonly siteId: string;
      readonly sitePublicId: string;
      readonly data: Record<string, unknown>;
    }
  | { readonly kind: "unchanged"; readonly seed: CaptchaSiteSeed };

export interface ApplyContext {
  readonly keys: CaptchaKeys;
  /** Tenant que el mismo seed crea (en dry-run puede no existir todavía). */
  readonly platformSlug: string;
  readonly dryRun: boolean;
  readonly sink: SecretsSink | undefined;
  /** Host de la login-ui propia (`LOGIN_UI_URL`) para el resguardo del login propio. */
  readonly loginUiHost: string;
}

/** Agrega los problemas del resguardo del login propio; `false` si hubo alguno. */
function guardLoginUi(
  config: SiteConfig,
  seed: CaptchaSiteSeed,
  at: string,
  ctx: ApplyContext,
  problems: string[],
): boolean {
  const found = loginUiGuardProblems(config, seed.allowedHosts, ctx.loginUiHost);
  for (const p of found) problems.push(`${at}.config: ${p}`);
  return found.length === 0;
}

export interface ApplyResult {
  readonly report: CaptchaSeedReport;
  readonly events: readonly CaptchaAuditEvent[];
}

async function planSite(
  tx: Tx,
  seed: CaptchaSiteSeed,
  at: string,
  ctx: ApplyContext,
  problems: string[],
): Promise<Plan | undefined> {
  const tenant = await tx.tenant.findFirst({ where: { slug: seed.tenant } });
  if (tenant === null) {
    if (ctx.dryRun && seed.tenant === ctx.platformSlug) {
      return planCreate(seed, undefined, at, ctx, problems);
    }
    throw new SeedCaptchaConflictError("SITE_TENANT_NOT_FOUND");
  }
  if (tenant.deletedAt !== null) throw new SeedCaptchaConflictError("SITE_TENANT_DELETED");
  const ref = { id: tenant.id, publicId: tenant.publicId };
  const found = await tx.captchaSite.findFirst({
    where: { tenantId: tenant.id, name: seed.name, deletedAt: null },
  });
  if (found === null) {
    const deleted = await tx.captchaSite.findFirst({
      where: { tenantId: tenant.id, name: seed.name, NOT: { deletedAt: null } },
    });
    if (deleted !== null) throw new SeedCaptchaConflictError("SITE_DELETED");
    return planCreate(seed, ref, at, ctx, problems);
  }
  // Misma semántica que el PATCH: la config guardada es la base, lo ausente se conserva.
  const data: Record<string, unknown> = {};
  if (!sameHosts(found.allowedHosts, seed.allowedHosts)) data.allowedHosts = [...seed.allowedHosts];
  if (seed.status !== undefined && seed.status !== found.status) data.status = seed.status;
  const stored = readSiteConfig(found.config);
  let effective = stored;
  if (seed.config !== undefined) {
    const parsed = validateSiteConfigInput(
      seed.config,
      ctx.keys.servicesFor(found.id, found.masterKeyVersion, found.masterKeyVersion, true)
        .riddleMac,
      stored,
    );
    if (!parsed.ok) {
      for (const p of parsed.problems) problems.push(`${at}.config: ${p}`);
      return undefined;
    }
    effective = parsed.config;
    if (canonical(storableConfig(parsed.config)) !== canonical(storableConfig(stored))) {
      data.config = storableConfig(parsed.config);
    }
  }
  // Lo declarado es el estado final: si no cumple el resguardo, el seed falla aunque no cambie nada.
  if (!guardLoginUi(effective, seed, at, ctx, problems)) return undefined;
  if (Object.keys(data).length === 0) return { kind: "unchanged", seed };
  return {
    kind: "update",
    seed,
    tenant: ref,
    siteId: found.id,
    sitePublicId: found.publicId,
    data,
  };
}

function planCreate(
  seed: CaptchaSiteSeed,
  tenant: { id: string; publicId: string } | undefined,
  at: string,
  ctx: ApplyContext,
  problems: string[],
): Plan | undefined {
  // Sin base todavía (el HMAC real necesita el id del sitio): valida forma y respuestas obligatorias.
  const pre = validateSiteConfigInput(seed.config ?? {}, (_id, answer) => answer, DEFAULT_CONFIG);
  if (!pre.ok) {
    for (const p of pre.problems) problems.push(`${at}.config: ${p}`);
    return undefined;
  }
  if (!guardLoginUi(pre.config, seed, at, ctx, problems)) return undefined;
  return { kind: "create", seed, tenant };
}

/**
 * Reconcilia los sitios del seed. Lanza `SeedCaptchaConfigError` (nada escrito) ante cualquier
 * problema de validación o si hay que crear un sitio sin destino de secretas.
 */
export async function applyCaptchaSites(
  tx: Tx,
  sites: readonly CaptchaSiteSeed[],
  ctx: ApplyContext,
): Promise<ApplyResult> {
  const problems: string[] = [];
  const plans: Plan[] = [];
  for (const [i, seed] of sites.entries()) {
    const plan = await planSite(tx, seed, `captchaSites[${String(i)}]`, ctx, problems);
    if (plan !== undefined) plans.push(plan);
  }
  if (problems.length > 0) throw new SeedCaptchaConfigError(problems);
  const creates = plans.filter((p) => p.kind === "create").length;
  if (!ctx.dryRun && creates > 0 && ctx.sink === undefined) {
    throw new SeedCaptchaConfigError([
      "GUARDIAN_SEED_SECRETS_OUT (o --secrets-out): obligatorio para crear sitios de captcha (la secreta no se puede recuperar después)",
    ]);
  }

  const reports: SiteReport[] = [];
  const events: CaptchaAuditEvent[] = [];
  const secrets: Record<string, { siteKey: string; secret: string }> = {};
  for (const plan of plans) {
    const label = `${plan.seed.tenant}/${plan.seed.name}`;
    reports.push({
      site: label,
      outcome:
        plan.kind === "create" ? "created" : plan.kind === "update" ? "updated" : "unchanged",
    });
    if (ctx.dryRun || plan.kind === "unchanged") continue;
    if (plan.kind === "update") {
      await tx.captchaSite.update({ where: { id: plan.siteId }, data: plan.data });
      events.push({
        action: "update",
        tenantId: plan.tenant.id,
        tenantPublicId: plan.tenant.publicId,
        sitePublicId: plan.sitePublicId,
      });
      continue;
    }
    // Alta: igual que `CaptchaSiteService.create` (fila, HMAC de respuestas con el id real, secreta).
    const tenant = plan.tenant;
    if (tenant === undefined) throw new SeedCaptchaConflictError("SITE_TENANT_NOT_FOUND");
    const siteKey = newSiteKey();
    const created = await tx.captchaSite.create({
      data: {
        tenantId: tenant.id,
        name: plan.seed.name,
        siteKey,
        secretHash: "",
        masterKeyVersion: ctx.keys.activeVersion(),
        allowedHosts: [...plan.seed.allowedHosts],
        ...(plan.seed.status === undefined ? {} : { status: plan.seed.status }),
        config: {},
      },
    });
    const parsed = validateSiteConfigInput(
      plan.seed.config ?? {},
      ctx.keys.servicesFor(created.id, created.masterKeyVersion, created.masterKeyVersion, true)
        .riddleMac,
    );
    if (!parsed.ok) {
      throw new SeedCaptchaConfigError(parsed.problems.map((p) => `${label}.config: ${p}`));
    }
    const secret = newSiteSecret(ctx.keys, created);
    await tx.captchaSite.update({
      where: { id: created.id },
      data: {
        secretHash: secret.hash,
        config: storableConfig(parsed.config) as Prisma.InputJsonObject,
      },
    });
    secrets[label] = { siteKey, secret: secret.plain };
    events.push({
      action: "create",
      tenantId: tenant.id,
      tenantPublicId: tenant.publicId,
      sitePublicId: created.publicId,
    });
  }
  // Las secretas se escriben al final y DENTRO de la transacción: si el archivo falla, no se
  // confirma ningún alta y no se pierde ninguna secreta.
  if (Object.keys(secrets).length > 0 && ctx.sink !== undefined) ctx.sink.write(secrets);
  const count = (o: SiteOutcome): number => reports.filter((r) => r.outcome === o).length;
  return {
    report: {
      created: count("created"),
      updated: count("updated"),
      unchanged: count("unchanged"),
      sites: reports,
    },
    events,
  };
}

// ----------------------------------------------------------------------------- archivo de secretas

/**
 * Archivo JSON `{ "<tenant>/<name>": { siteKey, secret } }`, permisos 0600. Si no existe se crea de
 * forma exclusiva; si existe se MEZCLA (se conservan las demás claves; una entrada del mismo sitio
 * se reemplaza porque el sitio no existía: es resto de un intento anterior que no llegó a confirmar).
 * Un archivo existente que no sea un objeto JSON hace fallar el seed (no se pisa).
 */
export function fileSecretsSink(path: string): SecretsSink {
  return {
    write(entries) {
      let current: Record<string, unknown> = {};
      const exists = existsSync(path);
      if (exists) {
        let parsed: unknown;
        try {
          const text = readFileSync(path, "utf8");
          parsed = text.trim() === "" ? {} : JSON.parse(text);
        } catch {
          throw new SeedCaptchaConfigError([
            "GUARDIAN_SEED_SECRETS_OUT: archivo ilegible o no es JSON",
          ]);
        }
        if (!isRecord(parsed)) {
          throw new SeedCaptchaConfigError([
            "GUARDIAN_SEED_SECRETS_OUT: el archivo no es un objeto JSON",
          ]);
        }
        current = parsed;
      }
      const body = `${JSON.stringify({ ...current, ...entries }, null, 2)}\n`;
      // `wx`: creación exclusiva; el modo 0600 se aplica en la creación (no hay ventana legible).
      writeFileSync(path, body, exists ? { mode: 0o600 } : { mode: 0o600, flag: "wx" });
      chmodSync(path, 0o600);
    },
  };
}
