// Ejecución de `guardian-seed`: crea el tenant de plataforma y su primer administrador. Patrón:
// operación idempotente por clave natural dentro de UNA transacción bajo advisory lock (varios Jobs a
// la vez se serializan y el segundo no encuentra nada que hacer):
//  - lo que ya existe NO se modifica (nunca se pisa una contraseña ni se reactiva algo borrado);
//  - el rol `admin` del tenant de plataforma se completa con los permisos que le falten (reejecutar
//    después de actualizar da los permisos nuevos); es el único cambio sobre lo existente;
//  - un tenant con borrado lógico NO se resucita: hay que restaurarlo a propósito (API);
//  - `captchaSites` del seed.json se reconcilian en la misma transacción (ver `seed-captcha.ts`);
//  - todo cambio pasa por los triggers de auditoría de datos con actor `system:guardian-seed`;
//  - el resultado y el log son solo estados y conteos: ni contraseñas ni hashes.
import { hashPassword, randomUuid } from "@josepanz/guardian-core";
import type { Prisma } from "@prisma/client";
import { ADVISORY_LOCKS } from "../core/prisma/advisory-locks";
import { withAuditContext } from "../core/prisma/audit-context";
import type { PrismaService } from "../core/prisma/prisma.service";
import {
  ADMIN_PERMISSIONS,
  ADMIN_ROLE_NAME,
  PLATFORM_PERMISSIONS,
} from "../modules/authz/permission-catalog";
import { bffClientSeeds } from "./seed-clients";
import {
  applyFederationSources,
  type FederationSeedDeps,
  type FederationSeedReport,
} from "./seed-federation";
import { applyLegalDocuments, type LegalSeedReport } from "./seed-legal";
import {
  applyOAuthClients,
  type OAuthClientSeedDeps,
  type OAuthClientSeedReport,
} from "./seed-oauth-clients";
import { applyResources, type ResourceSeedReport } from "./seed-resources";
import {
  applyCaptchaSites,
  type CaptchaAuditEvent,
  type CaptchaKeys,
  type CaptchaSeedReport,
  type SecretsSink,
} from "./seed-captcha";
import type { SeedPlan } from "./seed-settings";
import type { RawEnv } from "../core/config";

export type Outcome = "created" | "exists";

export interface SeedReport {
  readonly tenant: Outcome;
  readonly identitySource: Outcome;
  readonly admin: Outcome;
  readonly role: Outcome;
  readonly permissionsGranted: number;
  readonly clientsCreated: number;
  /** Solo si el seed declara `captchaSites`. */
  readonly captchaSites?: CaptchaSeedReport;
  /** Solo si el seed declara `resources`. */
  readonly resources?: ResourceSeedReport;
  /** Solo si el seed declara `legalDocuments`. */
  readonly legalDocuments?: LegalSeedReport;
  /** Solo si el seed declara `federationSources`. */
  readonly federationSources?: FederationSeedReport;
  /** Solo si el seed declara `oauthClients`. */
  readonly oauthClients?: OAuthClientSeedReport;
}

/** Dependencias de los sitios de captcha (solo se construyen si el seed declara sitios). */
export interface CaptchaSeedDeps {
  readonly keys: CaptchaKeys;
  readonly sink: SecretsSink | undefined;
  /** Host de la login-ui propia (`LOGIN_UI_URL`) para el resguardo del login propio. */
  readonly loginUiHost: string;
  /** Se invoca DESPUÉS de confirmar la transacción (registra `audit_event`). */
  readonly onCommitted?: (events: readonly CaptchaAuditEvent[]) => Promise<void>;
}

export class SeedConflictError extends Error {
  constructor(readonly code: "TENANT_DELETED" | "ADMIN_DELETED") {
    super(code);
    this.name = "SeedConflictError";
  }
}

export const SEED_ACTOR = "system:guardian-seed";

type Tx = Prisma.TransactionClient;

async function ensureTenant(tx: Tx, plan: SeedPlan) {
  const found = await tx.tenant.findFirst({ where: { slug: plan.tenant.slug } });
  if (found !== null) {
    if (found.deletedAt !== null) throw new SeedConflictError("TENANT_DELETED");
    return { row: found, outcome: "exists" as const };
  }
  const row = await tx.tenant.create({ data: { slug: plan.tenant.slug, name: plan.tenant.name } });
  return { row, outcome: "created" as const };
}

async function ensureSource(tx: Tx, tenantId: string): Promise<{ id: string; outcome: Outcome }> {
  const found = await tx.identitySource.findFirst({
    where: { tenantId, kind: "internal", deletedAt: null },
  });
  if (found !== null) return { id: found.id, outcome: "exists" };
  const row = await tx.identitySource.create({
    data: { tenantId, kind: "internal", name: "internal", priority: 10 },
  });
  return { id: row.id, outcome: "created" };
}

async function ensureAdmin(
  tx: Tx,
  plan: SeedPlan,
  tenantId: string,
  sourceId: string,
  passwordHash: string,
): Promise<{ id: string; outcome: Outcome }> {
  const found = await tx.user.findFirst({ where: { tenantId, email: plan.admin.email } });
  if (found !== null) {
    if (found.deletedAt !== null) throw new SeedConflictError("ADMIN_DELETED");
    return { id: found.id, outcome: "exists" };
  }
  const row = await tx.user.create({
    data: {
      tenantId,
      identitySourceId: sourceId,
      email: plan.admin.email,
      emailVerified: true,
      displayName: plan.admin.displayName,
      credential: { create: { passwordHash } },
    },
  });
  return { id: row.id, outcome: "created" };
}

async function ensureRole(
  tx: Tx,
  tenantId: string,
): Promise<{ id: string; outcome: Outcome; granted: number }> {
  const found = await tx.role.findFirst({
    where: { tenantId, name: ADMIN_ROLE_NAME, deletedAt: null },
  });
  const role =
    found ??
    (await tx.role.create({
      data: {
        tenantId,
        name: ADMIN_ROLE_NAME,
        description: "Administración total del tenant",
        system: true,
        privileged: true,
      },
    }));
  let granted = 0;
  for (const key of [...ADMIN_PERMISSIONS, ...PLATFORM_PERMISSIONS]) {
    const permission =
      (await tx.permission.findFirst({ where: { key, deletedAt: null } })) ??
      (await tx.permission.create({ data: { key } }));
    const link = await tx.rolePermission.findFirst({
      where: { roleId: role.id, permissionId: permission.id },
    });
    if (link === null) {
      await tx.rolePermission.create({ data: { roleId: role.id, permissionId: permission.id } });
      granted += 1;
    }
  }
  return { id: role.id, outcome: found === null ? "created" : "exists", granted };
}

export async function runSeed(
  prisma: Pick<PrismaService, "$transaction">,
  plan: SeedPlan,
  env: RawEnv,
  captcha?: CaptchaSeedDeps,
  federation?: FederationSeedDeps,
  oauthClientDeps?: OAuthClientSeedDeps,
): Promise<SeedReport> {
  // Argon2id es costoso: se calcula antes de abrir la transacción (y se descarta si el admin ya existe).
  const passwordHash = await hashPassword(plan.admin.password);
  let events: readonly CaptchaAuditEvent[] = [];
  const report = await withAuditContext(
    prisma as never,
    { actor: SEED_ACTOR, reason: "guardian-seed" },
    async (tx) => {
      await tx.$executeRaw`SELECT pg_advisory_xact_lock(${ADVISORY_LOCKS.SEED}::bigint)`;
      const tenant = await ensureTenant(tx, plan);
      const source = await ensureSource(tx, tenant.row.id);
      const admin = await ensureAdmin(tx, plan, tenant.row.id, source.id, passwordHash);
      const role = await ensureRole(tx, tenant.row.id);
      await tx.tenantMembership.upsert({
        where: { tenantId_userId: { tenantId: tenant.row.id, userId: admin.id } },
        create: { tenantId: tenant.row.id, userId: admin.id },
        update: {},
      });
      await tx.userRole.upsert({
        where: { userId_roleId: { userId: admin.id, roleId: role.id } },
        create: {
          userId: admin.id,
          roleId: role.id,
          tenantId: tenant.row.id,
          assignedBy: SEED_ACTOR,
        },
        update: {},
      });
      let clientsCreated = 0;
      for (const c of bffClientSeeds(env)) {
        const exists = await tx.client.findFirst({ where: { clientId: c.clientId } });
        const mfa = plan.clientMfa[c.clientId];
        const mfaJson =
          mfa === undefined
            ? undefined
            : (JSON.parse(JSON.stringify(mfa)) as Prisma.InputJsonObject);
        if (exists !== null) {
          // Lo declarado en el seed.json se aplica también a un cliente existente (idempotente).
          if (mfaJson !== undefined) {
            await tx.client.update({ where: { id: exists.id }, data: { mfa: mfaJson } });
          }
          continue;
        }
        await tx.client.create({
          data: {
            tenantId: tenant.row.id,
            clientId: c.clientId,
            name: c.name,
            type: "public",
            cookieSession: true,
            redirectUris: [...c.redirectUris],
            postLogoutRedirectUris: [...c.postLogoutRedirectUris],
            allowedOrigins: [...c.allowedOrigins],
            grantTypes: ["authorization_code", "refresh_token"],
            scopes: [...c.scopes],
            audiences: [...c.audiences],
            tokenEndpointAuthMethod: "none",
            ...(mfaJson === undefined ? {} : { mfa: mfaJson }),
          },
        });
        clientsCreated += 1;
      }
      let captchaSites: CaptchaSeedReport | undefined;
      if (plan.captchaSites.length > 0) {
        if (captcha === undefined) throw new Error("CAPTCHA_DEPS_MISSING");
        const applied = await applyCaptchaSites(tx, plan.captchaSites, {
          keys: captcha.keys,
          platformSlug: plan.tenant.slug,
          dryRun: false,
          sink: captcha.sink,
          loginUiHost: captcha.loginUiHost,
        });
        captchaSites = applied.report;
        events = applied.events;
      }
      const resources =
        plan.resources.length > 0
          ? await applyResources(tx, tenant.row.id, plan.resources)
          : undefined;
      const legalDocuments =
        plan.legalDocuments.length > 0
          ? await applyLegalDocuments(tx, tenant.row.id, plan.legalDocuments, new Date())
          : undefined;
      let federationSources: FederationSeedReport | undefined;
      if (plan.federationSources.length > 0) {
        if (federation === undefined) throw new Error("FEDERATION_DEPS_MISSING");
        federationSources = await applyFederationSources(
          tx,
          tenant.row.id,
          plan.federationSources,
          federation,
          randomUuid,
        );
      }
      // Después de `resources`: un M2M recibe permisos de recursos declarados en el mismo seed.
      let oauthClients: OAuthClientSeedReport | undefined;
      if (plan.oauthClients.length > 0) {
        if (oauthClientDeps === undefined) throw new Error("OAUTH_CLIENT_DEPS_MISSING");
        oauthClients = await applyOAuthClients(
          tx,
          tenant.row.id,
          plan.oauthClients,
          oauthClientDeps,
        );
      }
      return {
        tenant: tenant.outcome,
        identitySource: source.outcome,
        admin: admin.outcome,
        role: role.outcome,
        permissionsGranted: role.granted,
        clientsCreated,
        ...(captchaSites === undefined ? {} : { captchaSites }),
        ...(resources === undefined ? {} : { resources }),
        ...(legalDocuments === undefined ? {} : { legalDocuments }),
        ...(federationSources === undefined ? {} : { federationSources }),
        ...(oauthClients === undefined ? {} : { oauthClients }),
      };
    },
    plan.transaction,
  );
  if (events.length > 0) await captcha?.onCommitted?.(events);
  return report;
}

/** Dry-run de los sitios: mismas lecturas y validaciones, sin escribir nada ni tocar el archivo. */
export async function previewCaptchaSites(
  prisma: Pick<PrismaService, "$transaction">,
  plan: SeedPlan,
  captcha: CaptchaSeedDeps,
): Promise<CaptchaSeedReport> {
  const { report } = await prisma.$transaction(
    (tx) =>
      applyCaptchaSites(tx, plan.captchaSites, {
        keys: captcha.keys,
        platformSlug: plan.tenant.slug,
        dryRun: true,
        sink: undefined,
        loginUiHost: captcha.loginUiHost,
      }),
    plan.transaction,
  );
  return report;
}
