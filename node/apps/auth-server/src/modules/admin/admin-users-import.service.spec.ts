// Importación masiva de usuarios (20a): validación por fila, skipped sin pisar, dryRun, roles,
// hashes heredados con rehash al primer login y auditoría solo con conteos.
import * as core from "@josepanz/guardian-core";
import { pbkdf2Sync } from "node:crypto";
import { FakePrisma } from "../../../test/support/fake-prisma";
import { FakeClock } from "../../../test/support/harness";
import type { AdminPrincipal } from "../../common/auth/principal";
import type { AuditService } from "../audit/audit.service";
import type { AuthorizationService } from "../authz/authorization.service";
import type { EmailRuleFlowsService } from "../email-rules/email-rule-flows.service";
import { AttributesService } from "../attributes/attributes.service";
import { WebhookEventsService } from "../webhooks/webhook-events.service";
import { AdminUsersImportService } from "./admin-users-import.service";

const b64 = (b: Buffer): string => b.toString("base64").replace(/=+$/, "");
const salt = Buffer.from("0123456789abcdef");
const digest = b64(pbkdf2Sync("secreto", salt, 2000, 32, "sha256"));
const PBKDF2 = "$pbkdf2-sha256$i=2000$" + b64(salt) + "$" + digest;

async function setup(held: string[] = ["users:*", "roles:*"], flow: "allow" | "deny" = "allow") {
  const prisma = new FakePrisma();
  const clock = new FakeClock();
  const tenant = await prisma.tenant.create({ data: { slug: "demo", name: "Demo" } });
  const audit = vi.fn<(input: Record<string, unknown>) => Promise<void>>(() => Promise.resolve());
  const svc = new AdminUsersImportService(
    prisma.asPrisma(),
    { recordSafe: audit } as unknown as AuditService,
    { grantedKeys: () => Promise.resolve(held) } as unknown as AuthorizationService,
    { check: () => Promise.resolve(flow) } as unknown as EmailRuleFlowsService,
    new WebhookEventsService(prisma.asPrisma(), clock),
    new AttributesService(prisma.asPrisma()),
  );
  const caller = {
    userId: "u-admin",
    userPublicId: "adm1",
    tenantId: String(tenant.id),
    tenantPublicId: "t1",
    homeTenantId: String(tenant.id),
    sessionId: undefined,
    ip: undefined,
  } as AdminPrincipal;
  return { prisma, svc, caller, audit, tenantId: String(tenant.id) };
}

describe("AdminUsersImportService", () => {
  it("crea usuarios con credencial heredada, membresía y evento user.created (origin import)", async () => {
    const s = await setup();
    await s.prisma.webhookEndpoint.create({
      data: { tenantId: s.tenantId, events: ["user.created"], status: "active", deletedAt: null },
    });
    const res = await s.svc.import(
      s.caller,
      [
        { username: "Ana@Example.com", name: "Ana", passwordHash: PBKDF2, emailVerified: true },
        { username: "bob", email: "bob@example.com" },
      ],
      false,
    );
    expect(res).toEqual({ created: 2, skipped: 0, rejected: [], dryRun: false });
    expect(s.prisma.user.rows.map((u) => u.email).sort()).toEqual([
      "ana@example.com",
      "bob@example.com",
    ]);
    expect(s.prisma.user.rows.find((u) => u.email === "ana@example.com")?.emailVerified).toBe(true);
    expect(s.prisma.userCredential.rows).toHaveLength(1);
    expect(s.prisma.userCredential.rows[0]?.passwordHash).toBe(PBKDF2);
    expect(s.prisma.tenantMembership.rows).toHaveLength(2);
    const events = s.prisma.webhookEvent.rows;
    expect(events).toHaveLength(2);
    expect(events.every((e) => e.type === "user.created")).toBe(true);
    expect((events[0]?.payload as Record<string, unknown>).origin).toBe("import");
  });

  it("el hash heredado verifica y pide rehash (el primer login lo migra a Argon2id)", async () => {
    expect(await core.verifyPassword(PBKDF2, "secreto")).toBe(true);
    expect(core.needsRehash(PBKDF2)).toBe(true);
  });

  it("un usuario existente se omite sin pisarlo; el duplicado dentro del lote también", async () => {
    const s = await setup();
    await s.prisma.user.create({
      data: { tenantId: s.tenantId, email: "ana@example.com", displayName: "Original" },
    });
    const res = await s.svc.import(
      s.caller,
      [
        { username: "ana@example.com", name: "Otra", passwordHash: PBKDF2 },
        { username: "c@example.com" },
        { username: "C@example.com" },
      ],
      false,
    );
    expect(res).toMatchObject({ created: 1, skipped: 2, rejected: [] });
    expect(s.prisma.user.rows.find((u) => u.email === "ana@example.com")?.displayName).toBe(
      "Original",
    );
    expect(s.prisma.userCredential.rows).toHaveLength(0);
  });

  it("rechaza por fila con motivos cerrados y sigue con el resto", async () => {
    const s = await setup();
    const res = await s.svc.import(
      s.caller,
      [
        { username: "sin-correo" },
        { username: "malo@", email: "malo@" },
        { username: "x@example.com", phone: "abc" },
        { username: "h@example.com", passwordHash: "$1$md5$crypt" },
        { username: "ok@example.com" },
      ],
      false,
    );
    expect(res.created).toBe(1);
    expect(res.rejected).toEqual([
      { index: 0, reason: "email_required" },
      { index: 1, reason: "email_invalid" },
      { index: 2, reason: "phone_invalid" },
      { index: 3, reason: "password_hash_unsupported" },
    ]);
  });

  it("dryRun valida y cuenta pero no escribe", async () => {
    const s = await setup();
    const res = await s.svc.import(
      s.caller,
      [{ username: "a@example.com", passwordHash: PBKDF2 }, { username: "x" }],
      true,
    );
    expect(res).toEqual({
      created: 1,
      skipped: 0,
      rejected: [{ index: 1, reason: "email_required" }],
      dryRun: true,
    });
    expect(s.prisma.user.rows).toHaveLength(0);
    expect(s.prisma.userCredential.rows).toHaveLength(0);
  });

  it("reglas de email del tenant: en deny la fila se rechaza", async () => {
    const s = await setup(undefined, "deny");
    const res = await s.svc.import(s.caller, [{ username: "a@example.com" }], false);
    expect(res.rejected).toEqual([{ index: 0, reason: "email_not_allowed" }]);
    expect(s.prisma.user.rows).toHaveLength(0);
  });

  it("roles: asigna los permitidos; rechaza inexistentes, privilegiados y sin concesión", async () => {
    const s = await setup(["users:*"]);
    const mk = async (name: string, privileged: boolean, key: string) => {
      const role = await s.prisma.role.create({
        data: { tenantId: s.tenantId, name, privileged },
      });
      const perm = await s.prisma.permission.create({ data: { key } });
      await s.prisma.rolePermission.create({ data: { roleId: role.id, permissionId: perm.id } });
      return role;
    };
    const viewer = await mk("viewer", false, "users:read");
    await mk("root", true, "users:update");
    await mk("billing", false, "billing:write");
    const res = await s.svc.import(
      s.caller,
      [
        { username: "a@example.com", roles: ["viewer"] },
        { username: "b@example.com", roles: ["nope"] },
        { username: "c@example.com", roles: ["root"] },
        { username: "d@example.com", roles: ["billing"] },
      ],
      false,
    );
    expect(res.created).toBe(1);
    expect(res.rejected).toEqual([
      { index: 1, reason: "role_not_found" },
      { index: 2, reason: "role_privileged" },
      { index: 3, reason: "role_not_allowed" },
    ]);
    expect(s.prisma.userRole.rows).toHaveLength(1);
    expect(s.prisma.userRole.rows[0]?.roleId).toBe(viewer.id);
  });

  it("audita solo conteos: nunca hashes ni correos", async () => {
    const s = await setup();
    await s.svc.import(
      s.caller,
      [{ username: "a@example.com", passwordHash: PBKDF2 }, { username: "x" }],
      false,
    );
    expect(s.audit).toHaveBeenCalledTimes(1);
    const input = s.audit.mock.calls[0]?.[0];
    expect(input).toMatchObject({
      action: "admin.users.import",
      detail: { created: 1, skipped: 0, rejected: 1, dryRun: false },
    });
    const text = JSON.stringify(input);
    expect(text).not.toContain("pbkdf2");
    expect(text).not.toContain("example.com");
  });
  it("valida atributos extensibles por fila: guarda lo válido y rechaza lo no declarado o mal tipado", async () => {
    const s = await setup();
    await s.prisma.attributeDefinition.create({
      data: {
        tenantId: s.tenantId,
        entity: "user",
        key: "department",
        label: { es: "Área", en: "Dept", pt: "Área" },
        type: "string",
        required: true,
      },
    });
    const res = await s.svc.import(
      s.caller,
      [
        { username: "a@example.com", attributes: { department: "ventas" } },
        { username: "b@example.com", attributes: { department: 5 } },
        { username: "c@example.com", attributes: { nope: "x", department: "y" } },
        { username: "d@example.com" },
      ],
      false,
    );
    expect(res.created).toBe(1);
    expect(res.rejected).toEqual([
      { index: 1, reason: "attributes_invalid", fields: ["department.type"] },
      { index: 2, reason: "attributes_invalid", fields: ["nope.unknown"] },
      { index: 3, reason: "attributes_invalid", fields: ["department.required"] },
    ]);
    expect(s.prisma.user.rows[0]?.attributes).toEqual({ department: "ventas" });
  });
});
