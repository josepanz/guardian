// Política MFA por cliente OAuth (e2e, sin base): con el default global `optional`, un cliente que
// declara `mfa.mode: required` fuerza el enrolamiento y el `acr` 2 SOLO en sus logins; otro cliente del
// mismo tenant sigue entrando con un factor. La política se edita por la API con 422 y razones cerradas.
import { hashPassword, totp } from "@josepanz/guardian-core";
import request from "supertest";
import { api, seedAdminTenant, tokenFor } from "../support/admin-fixtures";
import { createTestApp, type TestApp } from "../support/app";
import { bodyOf, type JsonObject } from "../support/http";
import {
  LOGIN_UI_ORIGIN,
  PASSWORD,
  authorizeQuery,
  csrfFor,
  decodeJwt,
  newPkce,
  redeem,
  seedClient,
  type ClientSeed,
  type World,
} from "../support/oauth-fixtures";
import { ACR_MFA, ACR_SINGLE } from "../../src/modules/mfa/acr";
import { base32Decode } from "../../src/modules/mfa/base32";

const EMAIL = "persona@example.com";

describe("política MFA por cliente (e2e, sin base)", () => {
  let t: TestApp;
  let plain: ClientSeed;
  let strict: ClientSeed;
  const server = () => t.app.getHttpServer();

  beforeAll(async () => {
    t = await createTestApp({ THROTTLE_LIMIT: "5000", FORM_THROTTLE_LIMIT: "1000" });
    const tenant = await t.prisma.tenant.create({ data: { slug: "cli", name: "Cli" } });
    const tenantId = String(tenant.id);
    await t.prisma.identitySource.create({
      data: { tenantId, kind: "internal", name: "internal", priority: 10 },
    });
    const user = await t.prisma.user.create({
      data: { tenantId, email: EMAIL, emailVerified: true, displayName: EMAIL },
    });
    await t.prisma.userCredential.create({
      data: { userId: user.id, passwordHash: await hashPassword(PASSWORD) },
    });
    const world: World = {
      tenant: { id: tenantId, publicId: String(tenant.publicId), slug: "cli" },
      user: { id: "", publicId: "" },
    };
    plain = await seedClient(t, world);
    strict = await seedClient(t, world, { mfa: { mode: "required", allowedFactors: ["totp"] } });
  });
  afterAll(async () => {
    await t.app.close();
  });

  async function login(client: ClientSeed) {
    const pkce = newPkce();
    const res = await request(server())
      .get("/oauth2/authorize")
      .query(authorizeQuery({ client, pkce }))
      .expect(302);
    const id = new URL(String(res.headers.location)).searchParams.get("interaction_id") ?? "";
    const csrf = await csrfFor(t, id);
    const out = await request(server())
      .post(`/v1/interactions/${id}/login`)
      .set("Origin", LOGIN_UI_ORIGIN)
      .set("X-CSRF-Token", csrf)
      .send({ email: EMAIL, password: PASSWORD })
      .expect(200);
    return { id, csrf, pkce, next: bodyOf(out) };
  }

  async function claims(
    client: ClientSeed,
    ctx: { pkce: ReturnType<typeof newPkce> },
    outcome: JsonObject,
  ): Promise<JsonObject> {
    const resume = new URL(String(outcome.resumeUrl));
    const res = await request(server())
      .get(resume.pathname + resume.search)
      .expect(302);
    const code = new URL(String(res.headers.location)).searchParams.get("code") ?? "";
    const tokens = bodyOf(await redeem(t, client, { code, pkce: ctx.pkce }).expect(200));
    return decodeJwt(String(tokens.access_token)).payload;
  }

  it("el default es opcional: el cliente sin política entra con un factor (acr 1)", async () => {
    const ctx = await login(plain);
    expect(ctx.next.next).toBe("resume");
    expect((await claims(plain, ctx, ctx.next)).acr).toBe(ACR_SINGLE);
  });

  it("el cliente con `required` fuerza el enrolamiento, solo con sus factores, y emite acr 2", async () => {
    const ctx = await login(strict);
    expect(ctx.next).toEqual({ next: "mfa" });
    const post = (path: string, body: Record<string, unknown> = {}): request.Test =>
      request(server())
        .post(`/v1/interactions/${ctx.id}/mfa/${path}`)
        .set("Origin", LOGIN_UI_ORIGIN)
        .set("X-CSRF-Token", ctx.csrf)
        .send(body);
    const state = bodyOf(await request(server()).get(`/v1/interactions/${ctx.id}/mfa`).expect(200));
    expect(state).toMatchObject({ mode: "required", mustEnroll: true, enrollable: ["totp"] });
    // El cliente solo admite TOTP: enrolar un código por email se rechaza.
    await post("enroll/email").expect(404);
    const enrolled = bodyOf(await post("enroll/totp").expect(200));
    const code = totp(base32Decode(String(enrolled.secret)), t.clock.nowSeconds(), {
      digits: 6,
      algorithm: "SHA1",
    }).code;
    const done = bodyOf(
      await post("enroll/totp/confirm", { factorId: enrolled.factorId, code }).expect(200),
    );
    const payload = await claims(strict, ctx, done);
    expect(payload.acr).toBe(ACR_MFA);
    expect(payload.amr).toEqual(["pwd", "otp", "mfa"]);
  });

  it("con factor enrolado el otro cliente también pide segundo factor (política del usuario), pero no antes", async () => {
    t.clock.advanceSeconds(30);
    const ctx = await login(plain);
    // Regla existente: quien tiene un factor usable siempre es desafiado.
    expect(ctx.next).toEqual({ next: "mfa" });
  });

  describe("API de administración", () => {
    it("edita `mfa` del cliente con step-up y razones cerradas (422), y lo quita con null", async () => {
      const a = await seedAdminTenant(t, "alfa");
      const base = `/v1/admin/tenants/${a.tenant.publicId}/clients`;
      const strong = api(t, await tokenFor(t, a.admin, a.tenant, { acr: ACR_MFA }));
      const weak = api(t, await tokenFor(t, a.admin, a.tenant, { acr: ACR_SINGLE }));
      const create = {
        name: "App móvil",
        type: "public",
        grantTypes: ["authorization_code"],
        redirectUris: ["https://app.example.com/callback"],
        scopes: ["openid"],
        audiences: ["https://api.example.com"],
      };
      await weak.post(base, { ...create, mfa: { mode: "required" } }).expect(401);
      const bad = await strong.post(base, { ...create, mfa: { mode: "off", x: 1 } }).expect(422);
      expect(bodyOf(bad).reasons).toEqual(["mfa.unknownKey", "mfa.mode"]);
      const created = bodyOf(
        await strong
          .post(base, { ...create, mfa: { mode: "required", allowedFactors: ["totp"] } })
          .expect(201),
      );
      expect(created.mfa).toEqual({ mode: "required", allowedFactors: ["totp"] });
      const id = String(created.id);
      await strong.patch(`${base}/${id}`, { mfa: { allowedFactors: [] } }).expect(422);
      const cleared = bodyOf(await strong.patch(`${base}/${id}`, { mfa: null }).expect(200));
      expect(cleared.mfa).toBeNull();
    });

    it("la política MFA del tenant responde 422 con razones cerradas", async () => {
      const b = await seedAdminTenant(t, "beta");
      const strong = api(t, await tokenFor(t, b.admin, b.tenant, { acr: ACR_MFA }));
      const res = await strong
        .patch(`/v1/admin/tenants/${b.tenant.publicId}`, { mfa: { mode: "siempre" } })
        .expect(422);
      expect(bodyOf(res).reasons).toEqual(["mfa.mode"]);
    });
  });
});
