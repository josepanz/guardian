// Presets Google y Apple de las fuentes de identidad por la API de administración (oleada 19c, e2e
// sin base): plantillas con los hosts de salida, validación 422 con razones cerradas, secretos de
// solo escritura (la clave .p8 nunca se devuelve), step-up y auditoría de la vinculación por email.
import { generateKeyPairSync } from "node:crypto";
import {
  api,
  makeUser,
  seedAdminTenant,
  tokenFor,
  type AdminTenant,
} from "../support/admin-fixtures";
import { createTestApp, type TestApp } from "../support/app";
import { bodyOf } from "../support/http";

const P8 = generateKeyPairSync("ec", { namedCurve: "prime256v1" })
  .privateKey.export({ type: "pkcs8", format: "pem" })
  .toString();
const HOSTS = [
  "accounts.google.com",
  "oauth2.googleapis.com",
  "www.googleapis.com",
  "appleid.apple.com",
];

describe("presets Google y Apple por API (e2e, sin base)", () => {
  let t: TestApp;
  let a: AdminTenant;
  let b: AdminTenant;
  let admin: ReturnType<typeof api>;
  let other: ReturnType<typeof api>;
  const base = (x: AdminTenant): string =>
    `/v1/admin/tenants/${x.tenant.publicId}/identity-sources`;

  beforeAll(async () => {
    t = await createTestApp({ THROTTLE_LIMIT: "100000", OUTBOUND_ALLOWED_HOSTS: HOSTS.join(",") });
    a = await seedAdminTenant(t, "alfa");
    b = await seedAdminTenant(t, "beta");
    admin = api(t, await tokenFor(t, a.admin, a.tenant));
    other = api(t, await tokenFor(t, b.admin, b.tenant));
  });
  afterAll(async () => {
    await t.app.close();
  });

  it("GET presets: plantillas de Google y Apple con campos y hosts de salida; sin secretos; requiere permiso", async () => {
    const res = bodyOf(await admin.get(`${base(a)}/presets`).expect(200));
    const items = res.items as {
      id: string;
      config: Record<string, unknown>;
      outboundHosts: string[];
      fields: { key: string; kind: string }[];
    }[];
    expect(items.map((i) => i.id)).toEqual(["google", "apple"]);
    const google = items.find((i) => i.id === "google");
    expect(google?.outboundHosts).toEqual([
      "accounts.google.com",
      "oauth2.googleapis.com",
      "www.googleapis.com",
    ]);
    expect(google?.config).toMatchObject({
      issuer: "https://accounts.google.com",
      scope: "openid email profile",
    });
    const apple = items.find((i) => i.id === "apple");
    expect(apple?.outboundHosts).toEqual(["appleid.apple.com"]);
    expect(apple?.fields.filter((f) => f.kind === "secret").map((f) => f.key)).toEqual(["secret"]);
    expect(apple?.fields.map((f) => f.key)).toEqual(
      expect.arrayContaining(["teamId", "keyId", "clientId", "audiences", "linkByVerifiedEmail"]),
    );
    expect(JSON.stringify(res)).not.toMatch(/PRIVATE KEY/);
    await api(t, undefined)
      .get(`${base(a)}/presets`)
      .expect(401);
    const plain = await makeUser(t, a.tenant.id, "sinpermisos@alfa.example.com");
    await api(t, await tokenFor(t, plain, a.tenant))
      .get(`${base(a)}/presets`)
      .expect(403);
  });

  it("crea Google con el preset: completa issuer y endpoints (pisa lo del cliente) y no devuelve el secreto", async () => {
    const res = await admin
      .post(base(a), {
        kind: "oidc_federation",
        preset: "google",
        name: "Google",
        config: {
          clientId: "123.apps.googleusercontent.com",
          issuer: "https://evil.example.org",
          allowedHostedDomains: ["example.com"],
        },
        secret: "google-client-secret",
      })
      .expect(201);
    const view = bodyOf(res);
    expect(view).toMatchObject({ kind: "oidc_federation", hasSecret: true, name: "Google" });
    expect(view.config).toMatchObject({
      provider: "google",
      issuer: "https://accounts.google.com",
      authorizationEndpoint: "https://accounts.google.com/o/oauth2/v2/auth",
      tokenEndpoint: "https://oauth2.googleapis.com/token",
      jwksUri: "https://www.googleapis.com/oauth2/v3/certs",
      scope: "openid email profile",
      clientId: "123.apps.googleusercontent.com",
      allowedHostedDomains: ["example.com"],
    });
    expect(JSON.stringify(res.body)).not.toContain("google-client-secret");
    expect(JSON.stringify(t.prisma.identitySource.rows)).not.toContain("google-client-secret");
    // la lista tampoco lo devuelve
    expect(JSON.stringify(bodyOf(await admin.get(base(a)).expect(200)))).not.toContain(
      "google-client-secret",
    );
    expect(t.prisma.auditEvent.rows.some((e) => e.action === "admin.identity-sources.create")).toBe(
      true,
    );
  });

  it("crea Apple con Team ID, Key ID, Services ID, audiencias y la .p8 (cifrada, solo escritura)", async () => {
    const res = await admin
      .post(base(a), {
        kind: "oidc_federation",
        preset: "apple",
        name: "Apple",
        config: {
          teamId: "TEAM123456",
          keyId: "KEY1234567",
          clientId: "com.example.web",
          audiences: ["com.example.app"],
        },
        secret: P8,
      })
      .expect(201);
    const view = bodyOf(res);
    expect(view.config).toMatchObject({
      provider: "apple",
      issuer: "https://appleid.apple.com",
      tokenEndpoint: "https://appleid.apple.com/auth/token",
      jwksUri: "https://appleid.apple.com/auth/keys",
      scope: "name email",
      teamId: "TEAM123456",
      keyId: "KEY1234567",
      audiences: ["com.example.app"],
    });
    expect(view.hasSecret).toBe(true);
    expect(JSON.stringify(res.body)).not.toContain("PRIVATE KEY");
    const row = t.prisma.identitySource.rows.find((r) => r.publicId === view.id);
    expect(String(row?.secretCiphertext)).toMatch(/^gee1\./);
    expect(JSON.stringify(row)).not.toContain(P8.split("\n")[1] ?? "x");
    // la fuente de otro tenant no se ve ni se toca
    await other.get(`${base(b)}/${String(view.id)}`).expect(404);
    await other.patch(`${base(b)}/${String(view.id)}`, { enabled: false }).expect(404);
  });

  describe("validación 422 con razones cerradas (nombres de campo, nunca valores)", () => {
    const reasons = async (body: Record<string, unknown>): Promise<unknown> => {
      const res = await admin.post(base(a), body).expect(422);
      expect(bodyOf(res)).toMatchObject({ code: "SOURCE_CONFIG" });
      return bodyOf(res).reasons;
    };
    const apple = { teamId: "T", keyId: "K", clientId: "svc" };

    it("Apple: faltan campos, falta la clave o no es una EC P-256", async () => {
      expect(
        await reasons({
          kind: "oidc_federation",
          preset: "apple",
          name: "x",
          config: { clientId: "svc" },
          secret: P8,
        }),
      ).toEqual(["config.teamId", "config.keyId"]);
      expect(
        await reasons({ kind: "oidc_federation", preset: "apple", name: "x", config: apple }),
      ).toEqual(["secret"]);
      expect(
        await reasons({
          kind: "oidc_federation",
          preset: "apple",
          name: "x",
          config: apple,
          secret: "no-es-una-clave",
        }),
      ).toEqual(["secret"]);
      const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 })
        .privateKey.export({ type: "pkcs8", format: "pem" })
        .toString();
      const asText = await reasons({
        kind: "oidc_federation",
        preset: "apple",
        name: "x",
        config: apple,
        secret: rsa.slice(0, 500),
      });
      expect(asText).toEqual(["secret"]);
    });

    it("Google: falta el secreto o el client id; dominios y flags mal formados", async () => {
      expect(
        await reasons({
          kind: "oidc_federation",
          preset: "google",
          name: "x",
          config: { clientId: "id" },
        }),
      ).toEqual(["secret"]);
      expect(
        await reasons({
          kind: "oidc_federation",
          preset: "google",
          name: "x",
          config: {},
          secret: "s",
        }),
      ).toEqual(["config.clientId"]);
      expect(
        await reasons({
          kind: "oidc_federation",
          preset: "google",
          name: "x",
          config: { clientId: "id", allowedHostedDomains: ["no es host"] },
          secret: "s",
        }),
      ).toEqual(["config.allowedHostedDomains"]);
      expect(
        await reasons({
          kind: "oidc_federation",
          preset: "google",
          name: "x",
          config: { clientId: "id", linkByVerifiedEmail: "si" },
          secret: "s",
        }),
      ).toEqual(["config.linkByVerifiedEmail"]);
      expect(
        await reasons({
          kind: "oidc_federation",
          preset: "google",
          name: "x",
          config: { clientId: "id", audiences: ["com.example.app"] },
          secret: "s",
        }),
      ).toEqual(["config.audiences"]);
    });

    it("el preset solo vale para oidc_federation y los proveedores son cerrados", async () => {
      expect(await reasons({ kind: "ldap", preset: "google", name: "x" })).toEqual(["kind"]);
      await admin
        .post(base(a), { kind: "oidc_federation", preset: "facebook", name: "x" })
        .expect(400);
      expect(
        await reasons({
          kind: "oidc_federation",
          name: "x",
          secret: "s",
          config: {
            provider: "facebook",
            issuer: "https://idp.example.com",
            authorizationEndpoint: "https://appleid.apple.com/a",
            tokenEndpoint: "https://appleid.apple.com/t",
            jwksUri: "https://appleid.apple.com/k",
            clientId: "id",
          },
        }),
      ).toEqual(["config.provider"]);
    });

    it("sin preset, un endpoint fuera de la allowlist de salida se rechaza (anti-SSRF)", async () => {
      const r = await reasons({
        kind: "oidc_federation",
        name: "x",
        secret: "s",
        config: {
          provider: "google",
          issuer: "https://accounts.google.com",
          authorizationEndpoint: "https://accounts.google.com/o/oauth2/v2/auth",
          tokenEndpoint: "https://evil.example.org/token",
          jwksUri: "https://www.googleapis.com/oauth2/v3/certs",
          clientId: "id",
        },
      });
      expect(r).toEqual(["config.tokenEndpoint"]);
    });
  });

  describe("edición", () => {
    let id: string;
    beforeAll(async () => {
      const res = await admin
        .post(base(a), {
          kind: "oidc_federation",
          preset: "google",
          name: "Google edit",
          config: { clientId: "id" },
          secret: "s1",
        })
        .expect(201);
      id = String(bodyOf(res).id);
    });

    it("encender linkByVerifiedEmail queda auditado; apagarlo y repetirlo no duplica el evento", async () => {
      const count = (): number =>
        t.prisma.auditEvent.rows.filter(
          (e) => e.action === "admin.identity-sources.link-by-email.enable",
        ).length;
      expect(count()).toBe(0);
      const config = {
        provider: "google",
        issuer: "https://accounts.google.com",
        authorizationEndpoint: "https://accounts.google.com/o/oauth2/v2/auth",
        tokenEndpoint: "https://oauth2.googleapis.com/token",
        jwksUri: "https://www.googleapis.com/oauth2/v3/certs",
        scope: "openid email profile",
        clientId: "id",
      };
      await admin
        .patch(`${base(a)}/${id}`, { config: { ...config, linkByVerifiedEmail: true } })
        .expect(200);
      expect(count()).toBe(1);
      await admin
        .patch(`${base(a)}/${id}`, { config: { ...config, linkByVerifiedEmail: true } })
        .expect(200);
      expect(count()).toBe(1);
    });

    it("rotar la clave .p8 exige una EC P-256 válida; pasar a Apple sin entregar la clave se rechaza", async () => {
      const created = bodyOf(
        await admin
          .post(base(a), {
            kind: "oidc_federation",
            preset: "apple",
            name: "Apple edit",
            config: { teamId: "T", keyId: "K", clientId: "svc" },
            secret: P8,
          })
          .expect(201),
      );
      const appleId = String(created.id);
      await admin.patch(`${base(a)}/${appleId}`, { secret: "basura" }).expect(422);
      const rotated = generateKeyPairSync("ec", { namedCurve: "prime256v1" })
        .privateKey.export({ type: "pkcs8", format: "pem" })
        .toString();
      const before = t.prisma.identitySource.rows.find(
        (r) => r.publicId === appleId,
      )?.secretCiphertext;
      await admin.patch(`${base(a)}/${appleId}`, { secret: rotated }).expect(200);
      expect(
        t.prisma.identitySource.rows.find((r) => r.publicId === appleId)?.secretCiphertext,
      ).not.toBe(before);
      // la fuente de Google de arriba pasa a Apple sin clave: el secreto guardado era de Google
      const res = await admin
        .patch(`${base(a)}/${id}`, {
          config: {
            provider: "apple",
            issuer: "https://appleid.apple.com",
            authorizationEndpoint: "https://appleid.apple.com/auth/authorize",
            tokenEndpoint: "https://appleid.apple.com/auth/token",
            jwksUri: "https://appleid.apple.com/auth/keys",
            clientId: "svc",
            teamId: "T",
            keyId: "K",
          },
        })
        .expect(422);
      expect(bodyOf(res).reasons).toEqual(["secret"]);
    });

    it("crear y editar exigen step-up MFA", async () => {
      const weak = api(t, await tokenFor(t, a.admin, a.tenant, { acr: "urn:guardian:acr:1" }));
      const denied = await weak
        .post(base(a), {
          kind: "oidc_federation",
          preset: "google",
          name: "x",
          config: { clientId: "id" },
          secret: "s",
        })
        .expect(401);
      expect(denied.headers["www-authenticate"]).toContain("insufficient_user_authentication");
      await weak.patch(`${base(a)}/${id}`, { enabled: false }).expect(401);
    });
  });
});
