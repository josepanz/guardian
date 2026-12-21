// Seed demo (idempotente: upsert por claves únicas, todo en una transacción). Crea: tenant `demo`,
// admin con permisos (Argon2id vía core), un cliente SPA y uno M2M, y los 3 ClientProfile de
// ejemplo. Ejecutar con `pnpm --filter ./apps/auth-server exec prisma db seed`.
// No escribe secretos ni PII en el log: solo cuenta lo que creó.
import { hashPassword } from "@josepanz/guardian-core";
import { PrismaClient } from "@prisma/client";
import { readProcessEnv } from "../src/core/config";
import {
  ADMIN_PERMISSIONS,
  ADMIN_ROLE,
  API_CLIENT_SEED,
  PLATFORM_PERMISSIONS,
  bffClientSeeds,
  CLIENT_PROFILE_SEEDS,
  CONSUMER_SEED,
  M2M_CLIENT_SEED,
  NATIVE_CLIENT_SEED,
  SOURCE_SEED,
  SPA_CLIENT_SEED,
  TENANT_SEED,
  resolveSeedSettings,
} from "./seed-data";

const DAY_MS = 86_400_000;

async function main(): Promise<void> {
  const settings = resolveSeedSettings(readProcessEnv());
  for (const w of settings.warnings) process.stderr.write(`AVISO: ${w}\n`);
  const passwordHash = await hashPassword(settings.adminPassword);
  const env = readProcessEnv();
  // GUARDIAN_DATABASE_URL (schema.prisma) con fallback legado a DATABASE_URL.
  const legacyUrl = env.GUARDIAN_DATABASE_URL ? undefined : env.DATABASE_URL;
  const prisma = new PrismaClient(legacyUrl ? { datasourceUrl: legacyUrl } : undefined);
  try {
    await prisma.$transaction(
      async (tx) => {
        const tenant = await tx.tenant.upsert({
          where: { slug: TENANT_SEED.slug },
          create: { ...TENANT_SEED },
          update: {},
        });

        // Los únicos de nombre son parciales (solo filas vivas): no hay `upsert` por clave compuesta.
        const source =
          (await tx.identitySource.findFirst({
            where: { tenantId: tenant.id, name: "internal", deletedAt: null },
          })) ??
          (await tx.identitySource.create({
            data: { tenantId: tenant.id, kind: "internal", name: "internal", priority: 10 },
          }));

        const user = await tx.user.upsert({
          where: { tenantId_email: { tenantId: tenant.id, email: settings.adminEmail } },
          create: {
            tenantId: tenant.id,
            identitySourceId: source.id,
            email: settings.adminEmail,
            emailVerified: true,
            displayName: "Admin",
            credential: { create: { passwordHash } },
          },
          update: {},
        });
        await tx.tenantMembership.upsert({
          where: { tenantId_userId: { tenantId: tenant.id, userId: user.id } },
          create: { tenantId: tenant.id, userId: user.id },
          update: {},
        });

        const role =
          (await tx.role.findFirst({
            where: { tenantId: tenant.id, name: ADMIN_ROLE.name, deletedAt: null },
          })) ??
          (await tx.role.create({
            data: { tenantId: tenant.id, ...ADMIN_ROLE, system: true, privileged: true },
          }));
        for (const key of [...ADMIN_PERMISSIONS, ...PLATFORM_PERMISSIONS]) {
          const permission =
            (await tx.permission.findFirst({ where: { key, deletedAt: null } })) ??
            (await tx.permission.create({ data: { key } }));
          await tx.rolePermission.upsert({
            where: { roleId_permissionId: { roleId: role.id, permissionId: permission.id } },
            create: { roleId: role.id, permissionId: permission.id },
            update: {},
          });
        }
        await tx.userRole.upsert({
          where: { userId_roleId: { userId: user.id, roleId: role.id } },
          create: { userId: user.id, roleId: role.id, tenantId: tenant.id, assignedBy: "seed" },
          update: {},
        });

        for (const c of [SPA_CLIENT_SEED, M2M_CLIENT_SEED, NATIVE_CLIENT_SEED]) {
          await tx.client.upsert({
            where: { clientId: c.clientId },
            create: {
              tenantId: tenant.id,
              clientId: c.clientId,
              name: c.name,
              type: c.type,
              ...("applicationType" in c
                ? { applicationType: c.applicationType, requireConsent: c.requireConsent }
                : {}),
              redirectUris: [...c.redirectUris],
              postLogoutRedirectUris: [...c.postLogoutRedirectUris],
              allowedOrigins: [...c.allowedOrigins],
              grantTypes: [...c.grantTypes],
              scopes: [...c.scopes],
              audiences: [...c.audiences],
              tokenEndpointAuthMethod: c.tokenEndpointAuthMethod,
            },
            update: {},
          });
        }

        for (const c of bffClientSeeds(readProcessEnv())) {
          await tx.client.upsert({
            where: { clientId: c.clientId },
            create: {
              tenantId: tenant.id,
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
            },
            update: {},
          });
        }

        const profiles = new Map<string, string>();
        for (const p of CLIENT_PROFILE_SEEDS) {
          const existing = await tx.clientProfile.findFirst({
            where: { tenantId: tenant.id, name: p.name, deletedAt: null },
          });
          const row =
            existing ??
            (await tx.clientProfile.create({
              data: {
                tenantId: tenant.id,
                name: p.name,
                description: p.description,
                allowedAuthModes: [...p.allowedAuthModes],
                allowedTokenAuthMethods: [...p.allowedTokenAuthMethods],
                defaultScopes: [...p.defaultScopes],
                requireIp: p.requireIp,
                rateLimitPerMinute: p.rateLimitPerMinute,
                burst: p.burst,
                requireExpiry: p.requireExpiry,
                maxExpiryDays: p.maxExpiryDays,
              },
            }));
          profiles.set(p.name, row.id);
        }

        await tx.source.upsert({
          where: { tenantId_name: { tenantId: tenant.id, name: SOURCE_SEED.name } },
          create: { tenantId: tenant.id, ...SOURCE_SEED },
          update: {},
        });
        const consumer =
          (await tx.consumer.findFirst({
            where: { tenantId: tenant.id, name: CONSUMER_SEED.name, deletedAt: null },
          })) ?? (await tx.consumer.create({ data: { tenantId: tenant.id, ...CONSUMER_SEED } }));
        await tx.apiClient.upsert({
          where: { clientId: API_CLIENT_SEED.clientId },
          create: {
            tenantId: tenant.id,
            consumerId: consumer.id,
            profileId: profiles.get(API_CLIENT_SEED.profile) ?? null,
            clientId: API_CLIENT_SEED.clientId,
            name: API_CLIENT_SEED.name,
            allowedAuthModes: [...API_CLIENT_SEED.allowedAuthModes],
            scopes: [...API_CLIENT_SEED.scopes],
            rateLimitPerMinute: API_CLIENT_SEED.rateLimitPerMinute,
            burst: API_CLIENT_SEED.burst,
            expiresAt: new Date(Date.now() + API_CLIENT_SEED.expiryDays * DAY_MS),
          },
          update: {},
        });
      },
      { timeout: 60_000 },
    );
    process.stdout.write("Seed demo aplicado (tenant demo, admin, 4 clients, 3 client profiles)\n");
  } finally {
    await prisma.$disconnect();
  }
}

main().catch((error: unknown) => {
  const name = error instanceof Error ? error.name : "Error";
  process.stderr.write(`Seed fallido: ${name}\n`);
  process.exit(1);
});
