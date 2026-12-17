// Reglas de email en los flujos propios de guardian (oleada 16a), e2e sin base: configuración por
// tenant (GET/PUT), auto-registro público (enforce con respuesta uniforme 202, shadow, ruleset
// inexistente = fallo cerrado) y alta de usuario por la API de administración (422 EMAIL_NOT_ALLOWED).
import request from "supertest";
import { ConsoleNotificationAdapter } from "../../src/modules/notifications/console-notification.adapter";
import { seedApiWorld, type ApiWorld } from "../support/api-client-fixtures";
import { createTestApp, type TestApp } from "../support/app";
import { asObject, bodyOf, type JsonObject } from "../support/http";
import { LOGIN_UI_ORIGIN } from "../support/oauth-fixtures";

const PASSWORD = "una frase larga y distinta 2026";

describe("reglas de email en flujos propios (e2e, sin base)", () => {
  let t: TestApp;
  let w: ApiWorld;
  let outbox: readonly { template: string; to: string }[];
  const flows = (): string => `${w.base}/email-rules-flows`;
  const rs = (code = ""): string => `${w.base}/email-rulesets${code === "" ? "" : `/${code}`}`;
  const put = (body: Record<string, unknown>) => w.admin.put(flows(), body);
  const settings = (): Record<string, unknown> => {
    const row = t.prisma.tenant.rows.find((r) => r.id === w.adminTenant.tenant.id);
    if (row === undefined) throw new Error("sin tenant");
    return asObject(row.settings ?? {});
  };
  const register = (email: string): request.Test =>
    request(t.app.getHttpServer())
      .post("/v1/tenants/alfa/register")
      .set("Origin", LOGIN_UI_ORIGIN)
      .send({ email, password: PASSWORD });
  const exists = (email: string): boolean => t.prisma.user.rows.some((u) => u.email === email);
  const events = (code: string) => t.prisma.auditEvent.rows.filter((r) => r.code === code);

  beforeAll(async () => {
    t = await createTestApp({ THROTTLE_LIMIT: "100000", FORM_THROTTLE_LIMIT: "5000" });
    w = await seedApiWorld(t, "alfa");
    await t.prisma.identitySource.create({
      data: {
        tenantId: w.adminTenant.tenant.id,
        kind: "internal",
        name: "internal",
        priority: 10,
      },
    });
    const row = t.prisma.tenant.rows.find((r) => r.id === w.adminTenant.tenant.id);
    if (row === undefined) throw new Error("sin tenant");
    row.settings = { registration: { enabled: true } };
    outbox = t.app.get(ConsoleNotificationAdapter).outbox;
    await w.admin.post(rs(), { code: "altas", name: "Altas", aliasPolicy: "deny" }).expect(201);
    await w.admin
      .post(`${rs("altas")}/rules`, {
        effect: "allow",
        target: "domain",
        operator: "equals",
        pattern: "example.com",
      })
      .expect(201);
  });
  afterAll(async () => {
    await t.app.close();
  });
  beforeEach(async () => {
    await w.refresh();
  });

  describe("configuración por tenant", () => {
    it("GET vacío; PUT valida el formato y la existencia del ruleset y conserva el resto de settings", async () => {
      expect(bodyOf(await w.admin.get(flows()).expect(200))).toEqual({});
      await put({ register: { ruleset: "no-existe", mode: "enforce" } }).expect(422);
      await put({ register: { ruleset: "Mal_Code", mode: "enforce" } }).expect(400);
      await put({ register: { ruleset: "altas", mode: "otro" } }).expect(400);
      // `invite` no existe: guardian no tiene invitaciones por email
      await put({ invite: { ruleset: "altas", mode: "enforce" } }).expect(400);
      // en `off` no hace falta que el ruleset exista
      await put({ register: { ruleset: "futuro", mode: "off" } }).expect(200);
      const ok = bodyOf(
        await put({
          register: { ruleset: "altas", mode: "shadow" },
          adminCreate: { ruleset: "altas", mode: "enforce" },
        }).expect(200),
      );
      expect(ok).toEqual({
        register: { ruleset: "altas", mode: "shadow" },
        adminCreate: { ruleset: "altas", mode: "enforce" },
      });
      expect(settings().registration).toEqual({ enabled: true });
      expect(settings().emailRules).toEqual(ok);
      expect(t.prisma.auditEvent.rows.some((r) => r.code === "EMAIL_RULES_FLOWS_CHANGED")).toBe(
        true,
      );
      await put({}).expect(200);
      expect(bodyOf(await w.admin.get(flows()).expect(200))).toEqual({});
    });
  });

  describe("auto-registro público", () => {
    it("sin configuración: comportamiento anterior (se registra cualquiera)", async () => {
      await put({}).expect(200);
      await register("libre@other.org").expect(202);
      expect(exists("libre@other.org")).toBe(true);
    });

    it("enforce: respuesta uniforme 202, no crea ni notifica, y audita sin el email en claro", async () => {
      await put({ register: { ruleset: "altas", mode: "enforce" } }).expect(200);
      const before = outbox.length;
      const okRes = await register("buena@example.com").expect(202);
      expect(exists("buena@example.com")).toBe(true);
      const blocked: JsonObject[] = [];
      for (const email of ["mala@other.org", "alias+x@example.com"]) {
        const res = await register(email).expect(202);
        blocked.push(bodyOf(res));
        expect(exists(email)).toBe(false);
      }
      expect(blocked[0]).toEqual(bodyOf(okRes));
      expect(blocked[1]).toEqual(bodyOf(okRes));
      // solo el alta permitida mandó el email de verificación
      expect(outbox.slice(before).filter((m) => m.template === "email-verification")).toHaveLength(
        1,
      );
      const audits = events("EMAIL_RULES_FLOW_BLOCKED");
      expect(audits.length).toBeGreaterThanOrEqual(2);
      const detail = asObject(audits.at(-1)?.detail ?? {});
      expect(detail).toMatchObject({ flow: "register", resourceId: "altas" });
      expect(String(detail.emailHash)).toMatch(/^[0-9a-f]{16}$/);
      const dump = JSON.stringify(t.prisma.auditEvent.rows);
      expect(dump).not.toContain("mala@other.org");
      expect(dump).not.toContain("alias+x@example.com");
      expect(audits.map((a) => asObject(a.detail ?? {}).matchedBy).sort()).toEqual(
        expect.arrayContaining(["alias-policy", "default"]),
      );
    });

    it("shadow: deja pasar y audita lo que habría rechazado", async () => {
      await put({ register: { ruleset: "altas", mode: "shadow" } }).expect(200);
      const n = events("EMAIL_RULES_FLOW_SHADOW").length;
      await register("sombra@other.org").expect(202);
      expect(exists("sombra@other.org")).toBe(true);
      expect(events("EMAIL_RULES_FLOW_SHADOW")).toHaveLength(n + 1);
      expect(JSON.stringify(t.prisma.auditEvent.rows)).not.toContain("sombra@other.org");
    });

    it("ruleset inexistente: enforce falla cerrado (202 sin crear) y shadow deja pasar; ambos auditan el error", async () => {
      const row = t.prisma.tenant.rows.find((r) => r.id === w.adminTenant.tenant.id);
      if (row === undefined) throw new Error("sin tenant");
      const base = { registration: { enabled: true } };
      row.settings = { ...base, emailRules: { register: { ruleset: "borrado", mode: "enforce" } } };
      const n = events("EMAIL_RULES_FLOW_CONFIG_ERROR").length;
      await register("cierra@example.com").expect(202);
      expect(exists("cierra@example.com")).toBe(false);
      row.settings = { ...base, emailRules: { register: { ruleset: "borrado", mode: "shadow" } } };
      await register("pasa@example.com").expect(202);
      expect(exists("pasa@example.com")).toBe(true);
      expect(events("EMAIL_RULES_FLOW_CONFIG_ERROR")).toHaveLength(n + 2);
    });

    it("un ruleset suspendido apaga la validación (kill switch) y deja registrar", async () => {
      await put({ register: { ruleset: "altas", mode: "enforce" } }).expect(200);
      await w.admin.patch(rs("altas"), { status: "suspended" }).expect(200);
      await register("susp@other.org").expect(202);
      expect(exists("susp@other.org")).toBe(true);
      await w.admin.patch(rs("altas"), { status: "active" }).expect(200);
    });
  });

  describe("alta de usuario por la API de administración", () => {
    it("enforce: 422 genérico EMAIL_NOT_ALLOWED sin crear; permitido: 201", async () => {
      await put({ adminCreate: { ruleset: "altas", mode: "enforce" } }).expect(200);
      const bad = await w.admin.post(`${w.base}/users`, { email: "x@other.org" }).expect(422);
      expect(bodyOf(bad)).toMatchObject({ code: "EMAIL_NOT_ALLOWED", reasons: [] });
      expect(JSON.stringify(bad.body)).not.toContain("other.org");
      expect(exists("x@other.org")).toBe(false);
      await w.admin.post(`${w.base}/users`, { email: "a+t@example.com" }).expect(422);
      await w.admin.post(`${w.base}/users`, { email: "ok@example.com" }).expect(201);
      expect(exists("ok@example.com")).toBe(true);
    });

    it("shadow deja pasar; ruleset inexistente en enforce rechaza", async () => {
      await put({ adminCreate: { ruleset: "altas", mode: "shadow" } }).expect(200);
      await w.admin.post(`${w.base}/users`, { email: "sombra2@other.org" }).expect(201);
      const row = t.prisma.tenant.rows.find((r) => r.id === w.adminTenant.tenant.id);
      if (row === undefined) throw new Error("sin tenant");
      row.settings = {
        registration: { enabled: true },
        emailRules: { adminCreate: { ruleset: "borrado", mode: "enforce" } },
      };
      const res = await w.admin.post(`${w.base}/users`, { email: "y@example.com" }).expect(422);
      expect(bodyOf(res).code).toBe("EMAIL_NOT_ALLOWED");
    });
  });
});
