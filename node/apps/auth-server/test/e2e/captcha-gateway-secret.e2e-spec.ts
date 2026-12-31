// `PUT /captcha-sites/:siteId/gateway-secret`: secreta del proveedor gateway de solo escritura, con
// permiso, step-up, If-Match, validación del body y auditoría propia.
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { CaptchaSiteService } from "../../src/modules/captcha/captcha-site.service";
import { api, tokenFor } from "../support/admin-fixtures";
import { createTestApp, type TestApp } from "../support/app";
import { seedSite, type SiteSeed } from "../support/captcha-fixtures";
import { bodyOf } from "../support/http";

const SECRET = "secreta-del-proveedor-falsa";

let t: TestApp;
let s: SiteSeed;
const path = (): string => `${s.basePath}/${s.siteId}`;
const secretPath = (): string => `${path()}/gateway-secret`;

const row = () => {
  const found = t.prisma.captchaSite.rows.find((r) => r.publicId === s.siteId);
  if (found === undefined) throw new Error("sitio no sembrado");
  return found;
};
const opened = (): string | undefined =>
  t.app.get(CaptchaSiteService).gatewaySecretOf(row() as never);
const events = () =>
  t.prisma.auditEvent.rows.filter((e) => e.action === "admin.captcha-sites.gateway-secret");

beforeAll(async () => {
  t = await createTestApp({ THROTTLE_LIMIT: "100000", FORM_THROTTLE_LIMIT: "10000" });
  s = await seedSite(t, "gw-secret");
});
afterAll(async () => {
  await t.app.close();
});

describe("captcha: reemplazo de la secreta del proveedor gateway", () => {
  it("la guarda sellada, devuelve la vista sin exponerla y deja auditoría propia", async () => {
    expect(bodyOf(await s.admin.get(path()).expect(200)).hasGatewaySecret).toBe(false);
    const res = await s.admin
      .put(secretPath(), { secret: SECRET, reason: "alta del proveedor" })
      .expect(200);
    const body = bodyOf(res);
    expect(body.hasGatewaySecret).toBe(true);
    expect(res.headers.etag).toBe(`"${String(body.version)}"`);
    expect(res.text).not.toContain(SECRET);
    expect(row().gatewaySecret).not.toContain(SECRET);
    expect(row().changedReason).toBe("alta del proveedor");
    expect(opened()).toBe(SECRET);
    expect(events()).toHaveLength(1);
    expect(events()[0]).toMatchObject({
      resource: `captcha-site:${s.siteId}`,
      reason: "replaced",
      outcome: "success",
    });
    expect(JSON.stringify(events())).not.toContain(SECRET);
  });

  it("If-Match vigente aplica; uno viejo da 412 y no escribe", async () => {
    const version = Number(bodyOf(await s.admin.get(path()).expect(200)).version);
    const send = (value: string) =>
      s.admin.put(secretPath(), { secret: value }).set("If-Match", `"${String(version)}"`);
    await send("segunda").expect(200);
    const stale = await send("tercera").expect(412);
    expect(bodyOf(stale).code).toBe("VERSION_CONFLICT");
    expect(opened()).toBe("segunda");
    expect(events()).toHaveLength(2);
  });

  it("sin If-Match, si otro escribió entre la lectura y la escritura, relee y reintenta", async () => {
    const spy = vi.spyOn(t.prisma.captchaSite, "updateMany").mockResolvedValueOnce({ count: 0 });
    await s.admin.put(secretPath(), { secret: "cuarta" }).expect(200);
    expect(spy).toHaveBeenCalledTimes(2);
    spy.mockRestore();
    expect(opened()).toBe("cuarta");
  });

  it("valida el body", async () => {
    for (const body of [
      {},
      { secret: "" },
      { secret: "x".repeat(513) },
      { secret: 5 },
      { secret: "ok", reason: "" },
      { secret: "ok", reason: "x".repeat(201) },
      { secret: "ok", otra: true },
    ]) {
      await s.admin.put(secretPath(), body).expect(400);
    }
    expect(opened()).toBe("cuarta");
  });

  it("exige captcha:update con step-up MFA y no cruza tenants", async () => {
    const { admin, tenant } = s.world;
    const weak = api(t, await tokenFor(t, admin, tenant, { acr: "urn:guardian:acr:1" }));
    const denied = await weak.put(secretPath(), { secret: "no" }).expect(401);
    expect(denied.headers["www-authenticate"]).toContain("insufficient_user_authentication");
    const stale = api(
      t,
      await tokenFor(t, admin, tenant, { authTime: t.clock.nowSeconds() - 3600 }),
    );
    await stale.put(secretPath(), { secret: "no" }).expect(401);
    const other = await seedSite(t, "gw-secret-otro");
    await other.admin
      .put(`${other.basePath}/${s.siteId}/gateway-secret`, { secret: "no" })
      .expect(404);
    expect(opened()).toBe("cuarta");
  });

  it("POST y PATCH con gatewaySecret exigen el mismo step-up; sin él no cambian", async () => {
    const { admin, tenant } = s.world;
    const weak = api(t, await tokenFor(t, admin, tenant, { acr: "urn:guardian:acr:1" }));
    const patched = await weak.patch(path(), { gatewaySecret: "no" }).expect(401);
    expect(patched.headers["www-authenticate"]).toContain("insufficient_user_authentication");
    const created = await weak
      .post(s.basePath, { name: "sin-mfa", allowedHosts: ["app.example.org"], gatewaySecret: "no" })
      .expect(401);
    expect(created.headers["www-authenticate"]).toContain("insufficient_user_authentication");
    expect(t.prisma.captchaSite.rows.some((r) => r.name === "sin-mfa")).toBe(false);
    expect(opened()).toBe("cuarta");
    // Sin secreta, el mismo token débil sigue pudiendo editar el sitio como antes.
    await weak.patch(path(), { name: "renombrado" }).expect(200);
    expect(row().name).toBe("renombrado");
  });
});
