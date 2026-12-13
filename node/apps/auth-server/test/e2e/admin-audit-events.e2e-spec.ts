// Eventos de seguridad con catálogo (e2e, sin base): código, nombre y descripción i18n generados por
// el servidor, detalle tipado, filtros por código/actor/rango/traza, vista unificada con los cambios
// de datos (exige además data-audit:read) y verificación de la cadena con eventos v1 y v2 mezclados.
import { auditChainHash } from "@josepanz/guardian-core";
import { KeyRingService } from "../../src/core/crypto/key-ring.service";
import {
  api,
  assign,
  makeRole,
  makeUser,
  seedAdminTenant,
  tokenFor,
  type AdminTenant,
} from "../support/admin-fixtures";
import { createTestApp, type TestApp } from "../support/app";
import { bodyOf, type JsonObject } from "../support/http";

const items = (res: { body: unknown }): JsonObject[] => bodyOf(res).items as JsonObject[];

describe("eventos de seguridad con catálogo (e2e, sin base)", () => {
  let t: TestApp;
  let a: AdminTenant;
  let admin: ReturnType<typeof api>;
  let auditor: ReturnType<typeof api>;
  let base: string;
  let policyTrace = "";

  beforeAll(async () => {
    t = await createTestApp({ THROTTLE_LIMIT: "100000" });
    a = await seedAdminTenant(t, "alfa");
    base = `/v1/admin/tenants/${a.tenant.publicId}`;
    admin = api(t, await tokenFor(t, a.admin, a.tenant));
    const role = await makeRole(t, a.tenant.id, "auditor", ["audit:read"]);
    const u = await makeUser(t, a.tenant.id, "auditor@alfa.example.com");
    await assign(t, a.tenant.id, u.id, role.id);
    auditor = api(t, await tokenFor(t, u, a.tenant));
    // Evento viejo (ac1), como lo dejaba la versión anterior.
    const ring = t.app.get(KeyRingService).ring;
    const at = t.clock.nowSeconds();
    const scope = `tenant:${a.tenant.publicId}`;
    const hash = auditChainHash(ring, 1, scope, {
      seq: 1,
      at,
      prevHex: "0".repeat(64),
      actor: "legacy",
      action: "login",
      resource: "client:web",
      outcome: "success",
      reason: "",
    });
    await t.prisma.auditEvent.create({
      data: {
        scope,
        seq: 1,
        at: new Date(at * 1000),
        actor: "legacy",
        action: "login",
        resource: "client:web",
        outcome: "success",
        reason: "",
        prevHash: "0".repeat(64),
        hash,
        masterKeyVersion: 1,
        canonVersion: 1,
      },
    });
    // Hechos que generan eventos ac2.
    await admin.put(`${base}/login-policy`, { maxFailedAttempts: 7 }).expect(200);
    await admin.put(`${base}/branding`, { radius: 5 }).expect(200);
    await admin.post(`${base}/consumers`, { name: "billing" }).expect(201);
    policyTrace = String(
      (await t.prisma.auditEvent.findMany({})).find((e) => e.action === "admin.login-policy.update")
        ?.traceId,
    );
  });
  afterAll(async () => {
    await t.app.close();
  });

  it("cada evento trae código, nombre y descripción generados por el servidor (es por defecto)", async () => {
    const list = items(await admin.get(`${base}/audit`).expect(200));
    const policy = list.find((e) => e.action === "admin.login-policy.update");
    expect(policy).toMatchObject({
      code: "LOGIN_POLICY_CHANGED",
      canonVersion: 2,
      name: "Política de login cambiada",
      detail: {},
    });
    const consumer = list.find((e) => e.action === "admin.consumers.create");
    expect(consumer).toMatchObject({
      code: "CONFIG_CREATED",
      name: "Configuración creada",
      description: "Se creó consumers.",
      detail: { resource: "consumers", verb: "create" },
    });
  });

  it("?lang=en cambia el idioma; los eventos viejos (ac1) se muestran con código derivado y sin detalle sellado", async () => {
    const list = items(await admin.get(`${base}/audit?lang=en`).expect(200));
    expect(list.find((e) => e.action === "admin.login-policy.update")?.name).toBe(
      "Login policy changed",
    );
    const legacy = list.find((e) => e.actor === "legacy");
    expect(legacy).toMatchObject({
      code: "LOGIN_SUCCEEDED",
      canonVersion: 1,
      detail: null,
      name: "Sign-in",
    });
    await admin.get(`${base}/audit?lang=fr`).expect(400);
  });

  it("filtra por código (solo eventos con código sellado), actor, rango y trace id", async () => {
    const byCode = items(await admin.get(`${base}/audit?code=CONFIG_CREATED`).expect(200));
    expect(byCode.map((e) => e.action)).toEqual(["admin.consumers.create"]);
    await admin.get(`${base}/audit?code=config_created`).expect(400);

    const byActor = items(await admin.get(`${base}/audit?actor=legacy`).expect(200));
    expect(byActor).toHaveLength(1);

    const byTrace = items(await admin.get(`${base}/audit?traceId=${policyTrace}`).expect(200));
    expect(byTrace.map((e) => e.action)).toEqual(["admin.login-policy.update"]);
    await admin.get(`${base}/audit?traceId=no%20es%20valido`).expect(400);

    const future = new Date(t.clock.nowDate().getTime() + 3_600_000).toISOString();
    expect(items(await admin.get(`${base}/audit?from=${future}`).expect(200))).toHaveLength(0);
    expect(
      items(await admin.get(`${base}/audit?to=${future}`).expect(200)).length,
    ).toBeGreaterThanOrEqual(4);
    await admin.get(`${base}/audit?from=ayer`).expect(400);
  });

  it("vista unificada: includeData agrega los cambios de datos de la misma traza (sin valores)", async () => {
    await t.prisma.dataAuditLog.create({
      data: {
        seq: 1n,
        tableName: "tenant",
        recordId: a.tenant.id,
        recordPublicId: a.tenant.publicId,
        tenantId: a.tenant.id,
        operation: "U",
        audVersion: 3,
        changedColumns: ["settings"],
        oldData: { secreto: "no-sale" },
        newData: { secreto: "tampoco" },
        actor: `user:${a.admin.publicId}`,
        traceId: policyTrace,
        prevRowHash: "0".repeat(64),
        rowHash: "1".repeat(64),
      },
    });
    const res = await admin
      .get(`${base}/audit?traceId=${policyTrace}&includeData=true`)
      .expect(200);
    const event = items(res)[0];
    expect(event?.dataChanges).toEqual([
      {
        seq: 1,
        table: "tenant",
        recordId: a.tenant.publicId,
        operation: "update",
        version: 3,
        changedColumns: ["settings"],
        actor: `user:${a.admin.publicId}`,
      },
    ]);
    expect(JSON.stringify(res.body)).not.toContain("no-sale");
    // sin includeData, no hay vista unificada
    expect(
      items(await admin.get(`${base}/audit?traceId=${policyTrace}`).expect(200))[0],
    ).not.toHaveProperty("dataChanges");
  });

  it("includeData exige además data-audit:read (403 al auditor que solo tiene audit:read)", async () => {
    await auditor.get(`${base}/audit`).expect(200);
    await auditor.get(`${base}/audit?includeData=true`).expect(403);
  });

  it("la cadena con eventos v1 y v2 mezclados verifica por la API y detecta la manipulación del detalle", async () => {
    const ok = bodyOf(await admin.post(`${base}/audit/verify`, {}).expect(200));
    expect(ok.ok).toBe(true);
    const row = t.prisma.auditEvent.rows.find((r) => r.action === "admin.consumers.create");
    if (row === undefined) throw new Error("evento");
    row.detail = { resource: "consumers", verb: "delete" };
    const bad = bodyOf(await admin.post(`${base}/audit/verify`, {}).expect(200));
    expect(bad).toMatchObject({ ok: false, code: "HASH_MISMATCH" });
  });
});
