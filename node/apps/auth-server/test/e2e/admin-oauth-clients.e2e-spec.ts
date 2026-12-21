// Clientes OAuth por API (e2e, sin base): alta con redirect URIs estrictas, secreto mostrado UNA vez y
// que funciona en el token endpoint, rotación con gracia, JWKS (private_key_jwt), estado, borrado
// lógico con restore, aislamiento entre tenants (anti-BOLA) y que no queden secretos en lecturas,
// filas ni auditoría.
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
import { basic, tokenRequest } from "../support/oauth-fixtures";
import { generateKeyPairSync } from "node:crypto";

const BASE = (t: AdminTenant): string => `/v1/admin/tenants/${t.tenant.publicId}/clients`;
const AUD = "https://api.example.com";

const m2m = (name: string, over: Record<string, unknown> = {}): Record<string, unknown> => ({
  name,
  type: "confidential",
  grantTypes: ["client_credentials"],
  scopes: ["reports:read"],
  audiences: [AUD],
  ...over,
});
const spa = (name: string, over: Record<string, unknown> = {}): Record<string, unknown> => ({
  name,
  type: "public",
  grantTypes: ["authorization_code", "refresh_token"],
  redirectUris: ["https://app.example.com/callback"],
  allowedOrigins: ["https://app.example.com"],
  scopes: ["openid"],
  audiences: [AUD],
  ...over,
});
const reasons = (res: { body: unknown }): unknown => bodyOf(res).reasons;

describe("clientes OAuth por API (e2e, sin base)", () => {
  let t: TestApp;
  let a: AdminTenant;
  let b: AdminTenant;
  let admin: ReturnType<typeof api>;
  let auditor: ReturnType<typeof api>;
  let nobody: ReturnType<typeof api>;
  let other: ReturnType<typeof api>;

  // Los tests adelantan el reloj: los tokens de administración se emiten de nuevo en cada test.
  let aud: Awaited<ReturnType<typeof makeUser>>;
  let nb: Awaited<ReturnType<typeof makeUser>>;
  beforeAll(async () => {
    t = await createTestApp({ THROTTLE_LIMIT: "100000", FORM_THROTTLE_LIMIT: "10000" });
    a = await seedAdminTenant(t, "alfa");
    b = await seedAdminTenant(t, "beta");
    aud = await makeUser(t, a.tenant.id, "auditor@alfa.example.com");
    await assign(
      t,
      a.tenant.id,
      aud.id,
      (await makeRole(t, a.tenant.id, "aud", ["clients:read", "audit:read"])).id,
    );
    nb = await makeUser(t, a.tenant.id, "nadie@alfa.example.com");
  });
  beforeEach(async () => {
    admin = api(t, await tokenFor(t, a.admin, a.tenant));
    other = api(t, await tokenFor(t, b.admin, b.tenant));
    auditor = api(t, await tokenFor(t, aud, a.tenant));
    nobody = api(t, await tokenFor(t, nb, a.tenant));
  });
  afterAll(async () => {
    await t.app.close();
  });

  it("sin permiso: 403; con solo clients:read no se crea ni se ven borrados sin audit:read", async () => {
    await nobody.get(BASE(a)).expect(403);
    await nobody.post(BASE(a), m2m("x")).expect(403);
    await auditor.post(BASE(a), m2m("x")).expect(403);
    await auditor.get(BASE(a)).expect(200);
  });

  it("público: sin secreto, redirect URIs exactas; el client_id lo genera el servidor", async () => {
    const res = await admin.post(BASE(a), spa("SPA")).expect(201);
    const body = bodyOf(res);
    expect(body).toMatchObject({
      type: "public",
      status: "active",
      tokenEndpointAuthMethod: "none",
      redirectUris: ["https://app.example.com/callback"],
      secrets: [],
    });
    expect(String(body.clientId)).toMatch(/^cl_[0-9A-Za-z]+$/);
    expect(body).not.toHaveProperty("secret");
  });

  it("redirect URIs: comodines, http no loopback, fragmento, credenciales, relativas y duplicadas dan 422", async () => {
    for (const bad of [
      "https://*.example.com/cb",
      "https://app.example.com/*",
      "http://app.example.com/cb",
      "https://app.example.com/cb#frag",
      "https://user:pass@app.example.com/cb",
      "/relativa",
      "javascript:alert(1)",
      "https://app.example.com/a b",
    ]) {
      const res = await admin.post(BASE(a), spa("x", { redirectUris: [bad] })).expect(422);
      expect(reasons(res)).toContain("redirectUris");
      expect(JSON.stringify(res.body)).not.toContain("alert");
    }
    await admin
      .post(
        BASE(a),
        spa("x", { redirectUris: ["https://a.example.com/c", "https://a.example.com/c"] }),
      )
      .expect(422);
    // loopback http se admite fuera de producción
    await admin
      .post(BASE(a), spa("local", { redirectUris: ["http://localhost:5173/cb"] }))
      .expect(201);
  });

  it("grants: implicit y password no existen; el público no usa grants de confidencial; authorization_code exige redirect", async () => {
    for (const grants of [["implicit"], ["password"], ["authorization_code", "password"], []]) {
      const res = await admin.post(BASE(a), spa("g", { grantTypes: grants })).expect(422);
      expect(reasons(res)).toContain("grantTypes");
    }
    expect(
      reasons(
        await admin
          .post(BASE(a), spa("g", { grantTypes: ["client_credentials"], redirectUris: [] }))
          .expect(422),
      ),
    ).toContain("grantTypes.public");
    expect(
      reasons(await admin.post(BASE(a), spa("g", { redirectUris: [] })).expect(422)),
    ).toContain("redirectUris.required");
    expect(
      reasons(await admin.post(BASE(a), spa("g", { grantTypes: ["refresh_token"] })).expect(422)),
    ).toContain("grantTypes.refresh");
  });

  it("confidencial: el secreto viaja UNA vez, funciona en el token endpoint y no queda en lecturas, filas ni auditoría", async () => {
    const res = await admin.post(BASE(a), m2m("Servicio")).expect(201);
    const body = bodyOf(res);
    const secret = String(body.secret);
    expect(secret).toMatch(/^gcs1_/);
    expect(body).toMatchObject({ tokenEndpointAuthMethod: "client_secret_basic" });
    const clientId = String(body.clientId);

    const token = await tokenRequest(t, { grant_type: "client_credentials", scope: "reports:read" })
      .set("Authorization", basic(clientId, secret))
      .expect(200);
    expect(bodyOf(token)).toHaveProperty("access_token");

    for (const read of [
      await admin.get(`${BASE(a)}/${String(body.id)}`).expect(200),
      await admin.get(BASE(a)).expect(200),
    ]) {
      expect(JSON.stringify(read.body)).not.toContain(secret);
    }
    const rows = t.prisma.clientSecret.rows;
    expect(JSON.stringify(rows)).not.toContain(secret);
    expect(rows.at(-1)).toMatchObject({ generation: 1, hint: secret.slice(-4) });
    expect(JSON.stringify(t.prisma.auditEvent.rows)).not.toContain(secret);
  });

  it("rotación del secreto: la anterior vale hasta la gracia; sin gracia queda revocada; nuevo valor solo en la respuesta", async () => {
    const created = bodyOf(await admin.post(BASE(a), m2m("Rota")).expect(201));
    const old = String(created.secret);
    const id = `${BASE(a)}/${String(created.id)}`;
    const rotated = bodyOf(await admin.post(`${id}/secret`, { graceSeconds: 3600 }).expect(200));
    const fresh = String(rotated.secret);
    expect(fresh).not.toBe(old);
    expect(rotated.secrets).toHaveLength(2);
    const call = (s: string) =>
      tokenRequest(t, { grant_type: "client_credentials", scope: "reports:read" }).set(
        "Authorization",
        basic(String(created.clientId), s),
      );
    await call(old).expect(200);
    await call(fresh).expect(200);
    t.clock.advanceSeconds(3601);
    await call(old).expect(401);
    await call(fresh).expect(200);
    // sin gracia (0): la anterior muere ya (el token de administración también venció con el reloj)
    admin = api(t, await tokenFor(t, a.admin, a.tenant));
    const again = bodyOf(await admin.post(`${id}/secret`, {}).expect(200));
    await call(fresh).expect(401);
    await call(String(again.secret)).expect(200);
    // la lectura no vuelve a mostrarlo
    expect(JSON.stringify((await admin.get(id)).body)).not.toContain(String(again.secret));
    await admin.post(`${id}/secret`, { graceSeconds: 99_999_999 }).expect(400);
  });

  it("un cliente público no tiene secreto que rotar (409) y los campos inmutables dan 400", async () => {
    const pub = bodyOf(await admin.post(BASE(a), spa("P")).expect(201));
    await admin.post(`${BASE(a)}/${String(pub.id)}/secret`, {}).expect(409);
    await admin.patch(`${BASE(a)}/${String(pub.id)}`, { type: "confidential" }).expect(400);
    await admin
      .patch(`${BASE(a)}/${String(pub.id)}`, { tokenEndpointAuthMethod: "client_secret_basic" })
      .expect(400);
  });

  it("PATCH revalida todo el cliente y status suspended lo deja sin autenticar", async () => {
    const c = bodyOf(await admin.post(BASE(a), m2m("Edit")).expect(201));
    const id = `${BASE(a)}/${String(c.id)}`;
    const upd = await admin
      .patch(id, { name: "Edit 2", scopes: ["reports:read", "reports:write"] })
      .expect(200);
    expect(bodyOf(upd)).toMatchObject({
      name: "Edit 2",
      scopes: ["reports:read", "reports:write"],
    });
    await admin.patch(id, { accessTokenTtlSeconds: 10 }).expect(422);
    await admin.patch(id, { redirectUris: ["https://app.example.com/cb"] }).expect(422); // sin authorization_code
    await admin.patch(`${id}/status`, { status: "suspended" }).expect(200);
    await tokenRequest(t, { grant_type: "client_credentials" })
      .set("Authorization", basic(String(c.clientId), String(c.secret)))
      .expect(401);
    await admin.patch(`${id}/status`, { status: "active" }).expect(200);
    await tokenRequest(t, { grant_type: "client_credentials", scope: "reports:read" })
      .set("Authorization", basic(String(c.clientId), String(c.secret)))
      .expect(200);
    await admin.patch(`${id}/status`, { status: "borrado" }).expect(400);
  });

  it("private_key_jwt: solo claves públicas; se agregan, se retiran (con gracia) y no hay secreto", async () => {
    const created = bodyOf(
      await admin
        .post(BASE(a), m2m("Jwt", { tokenEndpointAuthMethod: "private_key_jwt" }))
        .expect(201),
    );
    expect(created).not.toHaveProperty("secret");
    const id = `${BASE(a)}/${String(created.id)}`;
    const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const pub = publicKey.export({ format: "jwk" });
    const priv = privateKey.export({ format: "jwk" });
    const bad = await admin.post(`${id}/jwks`, { publicJwk: priv }).expect(422);
    expect(JSON.stringify(bad.body)).not.toContain(String((priv as JsonObject).d));
    const added = bodyOf(await admin.post(`${id}/jwks`, { publicJwk: pub }).expect(201));
    expect(added.jwks).toHaveLength(1);
    expect(JSON.stringify(t.prisma.clientJwk.rows)).not.toContain(String((priv as JsonObject).d));
    const kid = String(added.kid);
    const grace = bodyOf(
      await admin.post(`${id}/jwks/${kid}/retire`, { graceSeconds: 600 }).expect(200),
    );
    expect((grace.jwks as JsonObject[])[0]?.expiresAt).not.toBeNull();
    const now = bodyOf(await admin.post(`${id}/jwks/${kid}/retire`, {}).expect(200));
    expect((now.jwks as JsonObject[])[0]?.status).toBe("revoked");
    await admin.post(`${id}/jwks/${kid}/retire`, {}).expect(404);
    // un cliente con secreto no admite JWKS
    const sec = bodyOf(await admin.post(BASE(a), m2m("Sec")).expect(201));
    await admin.post(`${BASE(a)}/${String(sec.id)}/jwks`, { publicJwk: pub }).expect(409);
  });

  it("borrado lógico: 404 al leer, oculto en el listado, visible con includeDeleted+audit:read, restore lo deja suspendido y sin credenciales", async () => {
    const c = bodyOf(await admin.post(BASE(a), m2m("Borrame")).expect(201));
    const id = `${BASE(a)}/${String(c.id)}`;
    await admin.delete(id).expect(204);
    await admin.get(id).expect(404);
    await admin.delete(id).expect(404);
    const ids = (r: { body: unknown }): unknown[] =>
      (bodyOf(r).items as JsonObject[]).map((i) => i.id);
    expect(ids(await admin.get(BASE(a)))).not.toContain(c.id);
    expect(ids(await admin.get(`${BASE(a)}?includeDeleted=true`))).toContain(c.id);
    await nobody.get(`${BASE(a)}?includeDeleted=true`).expect(403);
    await tokenRequest(t, { grant_type: "client_credentials" })
      .set("Authorization", basic(String(c.clientId), String(c.secret)))
      .expect(401);
    const back = bodyOf(await admin.post(`${id}/restore`).expect(200));
    expect(back).toMatchObject({ status: "suspended", deletedAt: null });
    expect((back.secrets as JsonObject[]).every((s) => s.status === "revoked")).toBe(true);
    await tokenRequest(t, { grant_type: "client_credentials" })
      .set("Authorization", basic(String(c.clientId), String(c.secret)))
      .expect(401);
    await admin.post(`${id}/restore`).expect(409); // ya no está borrado
    // se reactiva a propósito y se emite un secreto nuevo
    await admin.patch(`${id}/status`, { status: "active" }).expect(200);
    const fresh = bodyOf(await admin.post(`${id}/secret`, {}).expect(200));
    await tokenRequest(t, { grant_type: "client_credentials", scope: "reports:read" })
      .set("Authorization", basic(String(c.clientId), String(fresh.secret)))
      .expect(200);
  });

  it("anti-BOLA: el cliente de otro tenant, el inexistente y el de un API Client responden 404", async () => {
    const mine = bodyOf(await admin.post(BASE(a), m2m("Mio")).expect(201));
    await other.get(`${BASE(b)}/${String(mine.id)}`).expect(404);
    await other.patch(`${BASE(b)}/${String(mine.id)}`, { name: "x" }).expect(404);
    await other.post(`${BASE(b)}/${String(mine.id)}/secret`, {}).expect(404);
    await other.delete(`${BASE(b)}/${String(mine.id)}`).expect(404);
    await admin.get(`${BASE(a)}/no-existe`).expect(404);
    // cliente OAuth ligado a un API Client: se administra en api-clients, acá no existe
    const owned = await t.prisma.client.create({
      data: {
        tenantId: a.tenant.id,
        clientId: "ac_gestionado",
        name: "gest",
        type: "confidential",
      },
    });
    await t.prisma.apiClient.create({
      data: {
        tenantId: a.tenant.id,
        consumerId: a.tenant.id,
        clientId: "ac_gestionado",
        name: "gest",
        oauthClientId: owned.id,
      },
    });
    await admin.get(`${BASE(a)}/${String(owned.publicId)}`).expect(404);
    const listed = (bodyOf(await admin.get(BASE(a))).items as JsonObject[]).map((i) => i.clientId);
    expect(listed).not.toContain("ac_gestionado");
  });

  it("cliente nativo (RFC 8252): esquema propio y loopback sin puerto; consentimiento por defecto; reglas cerradas", async () => {
    const native = (name: string, over: Record<string, unknown> = {}): Record<string, unknown> =>
      spa(name, {
        applicationType: "native",
        redirectUris: ["com.example.app:/oauth2redirect", "http://127.0.0.1/callback"],
        postLogoutRedirectUris: ["com.example.app:/logout"],
        allowedOrigins: [],
        ...over,
      });
    const ok = bodyOf(await admin.post(BASE(a), native("Móvil")).expect(201));
    expect(ok).toMatchObject({
      applicationType: "native",
      type: "public",
      requireConsent: true,
      trustedFirstParty: false,
    });
    // Un cliente web sigue sin admitir esquemas propios (el loopback IP solo fuera de producción).
    const web = bodyOf(
      await admin.post(BASE(a), spa("w", { redirectUris: ["com.example.app:/cb"] })).expect(422),
    );
    expect(web.reasons).toContain("redirectUris");
    // Redirects inválidos para nativos.
    for (const bad of [
      "javascript:alert(1)",
      "myapp:/cb",
      "Com.Example.App:/cb",
      "http://localhost:8080/cb",
      "com.example.app:/cb#f",
      "com.example.app:/*",
    ]) {
      const res = await admin.post(BASE(a), native("x", { redirectUris: [bad] })).expect(422);
      expect(reasons(res)).toContain("redirectUris");
      expect(JSON.stringify(res.body)).not.toContain("alert");
    }
    // Solo público y sin sesión BFF.
    const conf = await admin
      .post(
        BASE(a),
        native("c", {
          type: "confidential",
          tokenEndpointAuthMethod: "client_secret_basic",
          redirectUris: ["https://app.example.com/cb"],
          postLogoutRedirectUris: [],
        }),
      )
      .expect(422);
    expect(reasons(conf)).toContain("applicationType.native.public");
    expect(
      reasons(await admin.post(BASE(a), native("b", { cookieSession: true })).expect(422)),
    ).toContain("applicationType.native.cookieSession");
    // Sin consentimiento con esquema propio: 422 salvo trustedFirstParty (auditado).
    const noConsent = await admin
      .post(BASE(a), native("nc", { requireConsent: false }))
      .expect(422);
    expect(reasons(noConsent)).toContain("requireConsent.nativePrivateScheme");
    const trusted = bodyOf(
      await admin
        .post(BASE(a), native("tr", { requireConsent: false, trustedFirstParty: true }))
        .expect(201),
    );
    expect(trusted.trustedFirstParty).toBe(true);
    expect(
      reasons(await admin.post(BASE(a), spa("tw", { trustedFirstParty: true })).expect(422)),
    ).toContain("trustedFirstParty.native");
    // El tipo de aplicación no cambia luego; el consentimiento no se puede apagar a posteriori.
    await admin.patch(`${BASE(a)}/${String(ok.id)}`, { applicationType: "web" }).expect(400);
    const off = await admin
      .patch(`${BASE(a)}/${String(ok.id)}`, { requireConsent: false })
      .expect(422);
    expect(reasons(off)).toContain("requireConsent.nativePrivateScheme");
    await admin
      .patch(`${BASE(a)}/${String(ok.id)}`, { redirectUris: ["http://[::1]:9/cb"] })
      .expect(200);
    expect(t.prisma.auditEvent.rows.map((r) => String(r.action))).toContain(
      "admin.oauth-clients.update-trusted-first-party",
    );
  });

  it("reglas del entorno (20e): la consola lee `production` con clients:read; sin permiso, 403", async () => {
    expect(bodyOf(await admin.get(`${BASE(a)}/rules`).expect(200))).toEqual({ production: false });
    expect(bodyOf(await auditor.get(`${BASE(a)}/rules`).expect(200))).toEqual({
      production: false,
    });
    await nobody.get(`${BASE(a)}/rules`).expect(403);
    await other.get(`${BASE(a)}/rules`).expect(404);
  });

  it("allowlist de recursos editable (20e): valida, aplica y audita solo si cambia", async () => {
    const created = bodyOf(await admin.post(BASE(a), spa("al")).expect(201));
    const url = `${BASE(a)}/${String(created.id)}`;
    const actions = (): string[] =>
      t.prisma.auditEvent.rows
        .map((r) => String(r.action))
        .filter((x) => x === "admin.oauth-clients.update-resource-allowlist");
    // Lo inválido no cambia nada (sin comodines ni valores que no son URI de recurso).
    expect(
      reasons(await admin.patch(url, { audiences: ["https://*.example.com"] }).expect(422)),
    ).toContain("audiences");
    expect(actions()).toHaveLength(0);
    const two = bodyOf(
      await admin.patch(url, { audiences: [AUD, "https://api2.example.com"] }).expect(200),
    );
    expect(two.audiences).toEqual([AUD, "https://api2.example.com"]);
    expect(actions()).toHaveLength(1);
    // Mandar lo mismo (aunque en otro orden) no es un cambio: no se audita de nuevo.
    await admin.patch(url, { audiences: ["https://api2.example.com", AUD] }).expect(200);
    expect(actions()).toHaveLength(1);
    // Sin permiso de edición: 403.
    await auditor.patch(url, { audiences: [AUD] }).expect(403);
  });

  it("atestación de app (20c): solo en nativos, forma cerrada, normalizada y auditada", async () => {
    const native = (name: string, over: Record<string, unknown> = {}): Record<string, unknown> =>
      spa(name, {
        applicationType: "native",
        redirectUris: ["com.example.app:/oauth2redirect"],
        allowedOrigins: [],
        ...over,
      });
    const fp =
      "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99";
    const android = { packageName: "com.example.app", certSha256: [fp] };
    const ios = { teamId: "ABCDE12345", bundleId: "com.example.app", environment: "production" };
    const created = bodyOf(
      await admin
        .post(BASE(a), native("Att", { attestation: { mode: "shadow", android, ios } }))
        .expect(201),
    );
    expect(created.attestation).toEqual({
      mode: "shadow",
      android: {
        packageName: "com.example.app",
        certSha256: [fp.replaceAll(":", "").toLowerCase()],
        requireDeviceIntegrity: "device",
        requirePlayRecognized: true,
      },
      ios,
    });
    const id = String(created.id);
    // Cambio de modo y de nivel exigido.
    const updated = bodyOf(
      await admin
        .patch(`${BASE(a)}/${id}`, {
          attestation: {
            mode: "enforce",
            android: { ...android, requireDeviceIntegrity: "strong" },
          },
        })
        .expect(200),
    );
    expect(updated.attestation).toMatchObject({
      mode: "enforce",
      android: { requireDeviceIntegrity: "strong" },
    });
    expect((updated.attestation as JsonObject).ios).toBeUndefined();
    // Razones cerradas (422): forma, plataforma faltante, huella mala y cliente web.
    for (const [doc, reason] of [
      [{ mode: "enforce" }, "attestation.platform"],
      [{ mode: "raro", android }, "attestation.mode"],
      [
        { mode: "enforce", android: { ...android, certSha256: ["abc"] } },
        "attestation.android.certSha256",
      ],
      [{ mode: "enforce", ios: { ...ios, teamId: "x" } }, "attestation.ios"],
      [{ mode: "enforce", android, extra: true }, "attestation.unknownKey"],
    ] as const) {
      const res = await admin.patch(`${BASE(a)}/${id}`, { attestation: doc }).expect(422);
      expect(reasons(res)).toContain(reason);
    }
    const web = bodyOf(await admin.post(BASE(a), spa("Web att")).expect(201));
    const notNative = await admin
      .patch(`${BASE(a)}/${String(web.id)}`, { attestation: { mode: "enforce", android } })
      .expect(422);
    expect(reasons(notNative)).toContain("attestation.notNative");
    // `null` la quita y vuelve a verse como apagada.
    const cleared = bodyOf(
      await admin.patch(`${BASE(a)}/${id}`, { attestation: null }).expect(200),
    );
    expect(cleared.attestation).toBeNull();
    expect(t.prisma.auditEvent.rows.map((r) => String(r.action))).toContain(
      "admin.oauth-clients.update-attestation",
    );
  });

  it("cada cambio queda auditado", () => {
    const actions = t.prisma.auditEvent.rows.map((r) => String(r.action));
    for (const verb of [
      "create",
      "update",
      "delete",
      "restore",
      "rotate-secret",
      "add-jwk",
      "retire-jwk",
      "disable",
      "enable",
    ]) {
      expect(actions).toContain(`admin.oauth-clients.${verb}`);
    }
  });
});
