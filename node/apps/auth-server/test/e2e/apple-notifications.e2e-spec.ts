// Notificaciones server-to-server de «Sign in with Apple» (oleada 20d, e2e sin Docker). El JWS se firma
// con una clave local de prueba cuya JWKS vive en la config de la fuente (el verificador del core es el
// mismo que usa la federación). Cubre: firma/iss/aud/iat, consent-revoked, account-delete, email-*,
// idempotencia, sub inexistente (200) y rate limit.
import { generateKeyPairSync, randomUUID } from "node:crypto";
import { SignJWT, exportJWK, importPKCS8 } from "jose";
import request from "supertest";
import { createTestApp, type TestApp } from "../support/app";
import { bodyOf } from "../support/http";
import { seedWorld, type World } from "../support/oauth-fixtures";

const KID = "apple-test-key";
const CLIENT_ID = "com.example.services";
const NATIVE_ID = "com.example.app";
const key = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
const OTHER = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
const pem = (k: typeof key): string =>
  k.privateKey.export({ type: "pkcs8", format: "pem" }).toString();

describe("notificaciones de Apple (e2e, sin base)", () => {
  let t: TestApp;
  let world: World;
  let sourcePublicId: string;
  let sourceId: string;

  beforeAll(async () => {
    t = await createTestApp({ THROTTLE_LIMIT: "5000", FORM_THROTTLE_LIMIT: "50" });
    world = await seedWorld(t);
    const jwk = { ...(await exportJWK(key.publicKey)), kid: KID, alg: "ES256", use: "sig" };
    sourceId = randomUUID();
    const row = await t.prisma.identitySource.create({
      data: {
        id: sourceId,
        tenantId: world.tenant.id,
        kind: "oidc_federation",
        name: "apple",
        config: {
          provider: "apple",
          issuer: "https://appleid.apple.com",
          clientId: CLIENT_ID,
          nativeClientIds: [NATIVE_ID],
          jwks: { keys: [jwk] },
        },
      },
    });
    sourcePublicId = String(row.publicId);
    await t.prisma.webhookEndpoint.create({
      data: {
        tenantId: world.tenant.id,
        endpointId: "wh_apple",
        name: "Sesiones",
        url: "https://hooks.example.com/in",
        events: ["session.revoked"],
      },
    });
  });
  afterAll(async () => {
    await t.app.close();
  });

  const url = (): string => `/v1/federation/apple/notifications/${sourcePublicId}`;
  const post = (payload: unknown, source = url()): request.Test =>
    request(t.app.getHttpServer()).post(source).send({ payload });

  async function jws(
    event: Record<string, unknown> | string,
    o: {
      iss?: string;
      aud?: string;
      iat?: number;
      jti?: string | null;
      signer?: typeof key;
    } = {},
  ): Promise<string> {
    const signer = await importPKCS8(pem(o.signer ?? key), "ES256");
    const jwt = new SignJWT({ events: typeof event === "string" ? event : JSON.stringify(event) })
      .setProtectedHeader({ alg: "ES256", kid: KID })
      .setIssuer(o.iss ?? "https://appleid.apple.com")
      .setAudience(o.aud ?? CLIENT_ID)
      .setIssuedAt(o.iat ?? t.clock.nowSeconds());
    if (o.jti !== null) jwt.setJti(o.jti ?? randomUUID());
    return jwt.sign(signer);
  }

  async function linked(sub: string): Promise<{ id: string; publicId: string }> {
    const user = await t.prisma.user.create({
      data: {
        tenantId: world.tenant.id,
        identitySourceId: sourceId,
        externalId: sub,
        email: `${sub}@example.com`,
        emailVerified: true,
        displayName: sub,
      },
    });
    return { id: String(user.id), publicId: String(user.publicId) };
  }
  const session = async (userId: string) =>
    t.prisma.session.create({
      data: {
        tenantId: world.tenant.id,
        userId,
        expiresAt: new Date(t.clock.nowDate().getTime() + 3_600_000),
      },
    });
  const audits = () =>
    t.prisma.auditEvent.rows.filter((r) => r.action === "federation.apple-notification");

  it("consent-revoked: desvincula la identidad, revoca sesiones y NO borra al usuario", async () => {
    const u = await linked("001.consent.0001");
    const s = await session(u.id);
    const before = audits().length;
    const res = await post(
      await jws({ type: "consent-revoked", sub: "001.consent.0001", event_time: 1 }),
    ).expect(200);
    expect(bodyOf(res)).toEqual({});
    const row = t.prisma.user.rows.find((r) => r.id === u.id);
    expect(row).toMatchObject({ externalId: null, identitySourceId: null, deletedAt: null });
    expect(t.prisma.session.rows.find((r) => r.id === s.id)?.revokedAt).toBeTruthy();
    expect(
      t.prisma.webhookEvent.rows.some(
        (e) => e.type === "session.revoked" && e.subject === u.publicId,
      ),
    ).toBe(true);
    expect(
      t.prisma.webhookEvent.rows.find((e) => e.type === "session.revoked")?.payload,
    ).toMatchObject({ reason: "federation_revoked" });
    expect(audits()).toHaveLength(before + 1);
  });

  it("account-delete: desvincula y revoca; el usuario local sigue existiendo", async () => {
    const u = await linked("001.delete.0002");
    const s = await session(u.id);
    await post(await jws({ type: "account-delete", sub: "001.delete.0002" })).expect(200);
    expect(t.prisma.user.rows.find((r) => r.id === u.id)).toMatchObject({
      externalId: null,
      deletedAt: null,
      status: "active",
    });
    expect(t.prisma.session.rows.find((r) => r.id === s.id)?.revokedAt).toBeTruthy();
  });

  it("email-disabled / email-enabled: solo auditoría", async () => {
    const u = await linked("001.email.0003");
    const s = await session(u.id);
    for (const type of ["email-disabled", "email-enabled"]) {
      await post(
        await jws({
          type,
          sub: "001.email.0003",
          email: "x@privaterelay.appleid.com",
          is_private_email: "true",
        }),
      ).expect(200);
    }
    expect(t.prisma.user.rows.find((r) => r.id === u.id)?.externalId).toBe("001.email.0003");
    expect(t.prisma.session.rows.find((r) => r.id === s.id)?.revokedAt ?? null).toBeNull();
    expect(audits().map((a) => a.reason)).toEqual(
      expect.arrayContaining(["EMAIL_DISABLED", "EMAIL_ENABLED"]),
    );
  });

  it("sub inexistente: 200 igual (no revela qué usuarios existen)", async () => {
    await post(await jws({ type: "consent-revoked", sub: "no.existe" })).expect(200);
  });

  it("idempotente: el mismo JWS (jti) dos veces actúa una sola vez; sin jti, por hash", async () => {
    await linked("001.idem.0004");
    const before = audits().length;
    const once = await jws({ type: "consent-revoked", sub: "001.idem.0004" });
    await post(once).expect(200);
    await post(once).expect(200);
    expect(audits()).toHaveLength(before + 1);
    const noJti = await jws({ type: "email-enabled", sub: "001.idem.0004" }, { jti: null });
    await post(noJti).expect(200);
    await post(noJti).expect(200);
    expect(audits()).toHaveLength(before + 2);
  });

  it("acepta aud = nativeClientIds; tipo desconocido se acepta sin actuar", async () => {
    await post(await jws({ type: "consent-revoked", sub: "x" }, { aud: NATIVE_ID })).expect(200);
    const before = audits().length;
    await post(await jws({ type: "algo-nuevo", sub: "x" })).expect(200);
    expect(audits()).toHaveLength(before + 1);
    expect(audits().at(-1)?.reason).toBe("UNKNOWN");
  });

  it("firma inválida, iss, aud, iat viejo/futuro, cuerpo roto: 400 y no se actúa", async () => {
    const u = await linked("001.bad.0005");
    const ev = { type: "consent-revoked", sub: "001.bad.0005" };
    const now = t.clock.nowSeconds();
    const bad = [
      await jws(ev, { signer: OTHER }),
      await jws(ev, { iss: "https://evil.example.com" }),
      await jws(ev, { aud: "com.otra.app" }),
      await jws(ev, { iat: now - 25 * 3600 }),
      await jws(ev, { iat: now + 3600 }),
      "no-es-un-jws",
      `${(await jws(ev)).split(".").slice(0, 2).join(".")}.`, // sin firma
    ];
    for (const payload of bad) await post(payload).expect(400);
    await request(t.app.getHttpServer()).post(url()).send({}).expect(400);
    await request(t.app.getHttpServer()).post(url()).send({ payload: 5 }).expect(400);
    expect(t.prisma.user.rows.find((r) => r.id === u.id)?.externalId).toBe("001.bad.0005");
  });

  it("fuente inexistente o que no es Apple: 404", async () => {
    await post(
      await jws({ type: "x", sub: "x" }),
      "/v1/federation/apple/notifications/nope",
    ).expect(404);
    const other = await t.prisma.identitySource.create({
      data: {
        tenantId: world.tenant.id,
        kind: "oidc_federation",
        name: "g",
        config: { provider: "google", clientId: "c" },
      },
    });
    await post(
      await jws({ type: "x", sub: "x" }),
      `/v1/federation/apple/notifications/${String(other.publicId)}`,
    ).expect(404);
  });

  it("rate limit por IP: pasado el tope responde 429", async () => {
    const codes: number[] = [];
    for (let i = 0; i < 60; i += 1) codes.push((await post("x")).status);
    expect(codes).toContain(429);
  });
});
