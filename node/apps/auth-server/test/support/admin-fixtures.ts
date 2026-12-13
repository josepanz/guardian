// Fixtures de la API de administración (e2e, sin base): tenants con su admin, roles con permisos,
// tokens de acceso propios con la audiencia de la API y un cliente HTTP mínimo. El token se emite
// con el mismo `TokenIssuerService` del servidor (firma real con la clave activa).
import { randomUUID } from "node:crypto";
import type { Client, Tenant } from "@prisma/client";
import request from "supertest";
import { ACR_MFA } from "../../src/modules/mfa/acr";
import { ADMIN_PERMISSIONS } from "../../src/modules/authz/permission-catalog";
import { TokenIssuerService } from "../../src/modules/tokens/token-issuer.service";
import type { TestApp } from "./app";

export interface Row {
  readonly id: string;
  readonly publicId: string;
  readonly [key: string]: unknown;
}

const asRow = (r: Record<string, unknown>): Row => r as unknown as Row;

export async function ensurePermission(t: TestApp, key: string): Promise<Row> {
  const found = await t.prisma.permission.findFirst({ where: { key } });
  return asRow(found ?? (await t.prisma.permission.create({ data: { key } })));
}

export async function makeRole(
  t: TestApp,
  tenantId: string,
  name: string,
  keys: readonly string[],
  over: Record<string, unknown> = {},
): Promise<Row> {
  const role = asRow(await t.prisma.role.create({ data: { tenantId, name, ...over } }));
  for (const key of keys) {
    const perm = await ensurePermission(t, key);
    await t.prisma.rolePermission.create({ data: { roleId: role.id, permissionId: perm.id } });
  }
  return role;
}

export async function makeUser(
  t: TestApp,
  tenantId: string,
  email: string,
  over: Record<string, unknown> = {},
): Promise<Row> {
  const user = asRow(
    await t.prisma.user.create({ data: { tenantId, email, emailVerified: true, ...over } }),
  );
  await t.prisma.tenantMembership.create({ data: { tenantId, userId: user.id } });
  return user;
}

export async function assign(
  t: TestApp,
  tenantId: string,
  userId: string,
  roleId: string,
  expiresAt: Date | null = null,
): Promise<void> {
  await t.prisma.userRole.create({ data: { userId, roleId, tenantId, expiresAt } });
}

export interface AdminTenant {
  readonly tenant: Row;
  readonly admin: Row;
  readonly adminRole: Row;
}

/** Tenant con su rol `admin` (sistema, privilegiado, catálogo completo) y un administrador. */
export async function seedAdminTenant(t: TestApp, slug: string): Promise<AdminTenant> {
  const tenant = asRow(await t.prisma.tenant.create({ data: { slug, name: slug.toUpperCase() } }));
  const adminRole = await makeRole(t, tenant.id, "admin", ADMIN_PERMISSIONS, {
    system: true,
    privileged: true,
  });
  const admin = await makeUser(t, tenant.id, `admin@${slug}.example.com`, { displayName: "Admin" });
  await assign(t, tenant.id, admin.id, adminRole.id);
  return { tenant, admin, adminRole };
}

export function adminAudience(t: TestApp): string {
  return t.config.adminApi.audience;
}

/** Access token para `user` (con sesión viva) y la audiencia indicada (la de la API por defecto). */
export async function tokenFor(
  t: TestApp,
  user: Row,
  tenant: Row,
  over: {
    audience?: string;
    sid?: string;
    dpopJkt?: string;
    acr?: string;
    authTime?: number;
  } = {},
): Promise<string> {
  const session = await t.prisma.session.create({
    data: {
      tenantId: tenant.id,
      userId: user.id,
      expiresAt: new Date(t.clock.nowDate().getTime() + 8 * 3_600_000),
    },
  });
  let client = await t.prisma.client.findFirst({ where: { clientId: "admin-console-test" } });
  client ??= await t.prisma.client.create({
    data: { tenantId: tenant.id, clientId: "admin-console-test", name: "Admin", type: "public" },
  });
  const issued = await t.app.get(TokenIssuerService).issueAccessToken({
    client: client as unknown as Client,
    tenant: { tokenProfile: "classic", ...tenant } as unknown as Tenant,
    subject: user.publicId,
    audience: [over.audience ?? adminAudience(t)],
    scope: "admin",
    sid: over.sid ?? String(session.publicId),
    authTime: over.authTime ?? t.clock.nowSeconds(),
    acr: over.acr ?? ACR_MFA, // por defecto, un administrador autenticado con segundo factor
    ...(over.dpopJkt === undefined ? {} : { dpopJkt: over.dpopJkt }),
  });
  return issued.token;
}

type Verb = "get" | "post" | "put" | "patch" | "delete";

export function api(t: TestApp, token: string | undefined) {
  const send = (method: Verb, path: string): request.Test => {
    const req = request(t.app.getHttpServer())[method](path);
    return token === undefined ? req : req.set("Authorization", `Bearer ${token}`);
  };
  return {
    get: (path: string) => send("get", path),
    post: (path: string, body: Record<string, unknown> = {}) => send("post", path).send(body),
    put: (path: string, body: Record<string, unknown> = {}) => send("put", path).send(body),
    patch: (
      path: string,
      body: Record<string, unknown> = {},
      headers: Record<string, string> = {},
    ) => send("patch", path).set(headers).send(body),
    delete: (path: string) => send("delete", path),
  };
}

export const uid = (): string => randomUUID();
