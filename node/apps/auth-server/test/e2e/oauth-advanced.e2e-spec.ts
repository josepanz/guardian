// token-exchange, jwt-bearer, DPoP, introspección, revocación, userinfo y logout (e2e, sin base).
import request from "supertest";
import { createTestApp, type TestApp } from "../support/app";
import { asObject, bodyOf } from "../support/http";
import {
  APP_REDIRECT,
  AUDIENCE,
  ISSUER,
  LOGIN_UI_ORIGIN,
  basic,
  decodeJwt,
  dpopProof,
  ecKeyPair,
  obtainCode,
  redeem,
  seedClient,
  seedConfidential,
  seedWorld,
  signedJwt,
  tokenRequest,
  type ClientSeed,
  type KeyPair,
  type World,
} from "../support/oauth-fixtures";

const EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange";
const JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const AT_TYPE = "urn:ietf:params:oauth:token-type:access_token";
const DOWNSTREAM = "https://downstream.example.com";
const EXT_ISSUER = "https://idp.example.com";
const EXT_AUDIENCE = "https://exchange.example.com";

/** Eventos `session.revoked` del outbox (20a), del más viejo al más nuevo. */
async function sessionRevokedReasons(t: TestApp): Promise<string[]> {
  // findMany y no `.rows`: este archivo también corre contra PostgreSQL real (vitest.integration).
  const rows = await t.prisma.webhookEvent.findMany({
    where: { type: "session.revoked" },
    orderBy: [{ createdAt: "asc" }, { id: "asc" }],
  });
  return rows.map((e) => String((e.payload as Record<string, unknown>).reason));
}

describe("grants avanzados y protocolos auxiliares (e2e, sin base)", () => {
  let t: TestApp;
  let world: World;
  let spa: ClientSeed;

  beforeAll(async () => {
    t = await createTestApp({ THROTTLE_LIMIT: "5000" });
    world = await seedWorld(t);
    await t.prisma.webhookEndpoint.create({
      data: {
        tenantId: world.tenant.id,
        endpointId: "wh_advanced",
        name: "Sesiones",
        url: "https://hooks.example.com/in",
        events: ["session.revoked"],
        status: "active",
        deletedAt: null,
      },
    });
    spa = await seedClient(t, world, {
      scopes: ["openid", "profile", "email", "reports:read"],
      postLogoutRedirectUris: ["https://app.example.com/"],
    });
  });
  afterAll(async () => {
    await t.app.close();
  });

  const http = (): ReturnType<typeof request> => request(t.app.getHttpServer());
  const withAuth = (c: ClientSeed, body: Record<string, string>): request.Test =>
    http()
      .post("/oauth2/token")
      .set("Authorization", basic(c.clientId, c.secret ?? ""))
      .type("form")
      .send(body);

  async function userTokens(client: ClientSeed = spa, scope = "openid reports:read") {
    const flow = await obtainCode(t, { client, scope });
    const res = await redeem(t, client, flow).expect(200);
    return bodyOf(res);
  }

  async function trustIssuer(
    over: Record<string, unknown> = {},
  ): Promise<KeyPair & { kid: string }> {
    const key = ecKeyPair();
    const kid = `ext-${String(Math.random()).slice(2, 8)}`;
    await t.prisma.trustedIssuer.create({
      data: {
        tenantId: world.tenant.id,
        issuer: EXT_ISSUER,
        jwks: { keys: [{ ...key.jwk, kid, alg: "ES256" }] },
        allowedAlgs: ["ES256"],
        allowedAudiences: [EXT_AUDIENCE],
        allowedClientIds: [],
        ...over,
      },
    });
    return { ...key, kid };
  }

  const extClaims = (over: Record<string, unknown> = {}): Record<string, unknown> => {
    const now = t.clock.nowSeconds();
    return {
      iss: EXT_ISSUER,
      sub: "ext-ana",
      aud: EXT_AUDIENCE,
      iat: now,
      exp: now + 120,
      jti: `j-${String(Math.random())}`,
      ...over,
    };
  };

  describe("token-exchange (RFC 8693)", () => {
    let svc: ClientSeed;
    let ext: KeyPair & { kid: string };
    beforeAll(async () => {
      svc = await seedConfidential(t, world, {
        grantTypes: ["client_credentials", EXCHANGE],
        scopes: ["openid", "reports:read"],
        audiences: [AUDIENCE, DOWNSTREAM],
      });
      ext = await trustIssuer({ allowedClientIds: [svc.clientId] });
    });
    const exchange = (subject: string, extra: Record<string, string> = {}): request.Test =>
      withAuth(svc, {
        grant_type: EXCHANGE,
        subject_token: subject,
        subject_token_type: AT_TYPE,
        audience: DOWNSTREAM,
        ...extra,
      });

    it("delegación: token con sub del usuario, act del cliente, audiencia pedida y scope reducido", async () => {
      const user = await userTokens();
      const res = await exchange(String(user.access_token), { scope: "reports:read" }).expect(200);
      const body = bodyOf(res);
      expect(body).toMatchObject({
        token_type: "Bearer",
        scope: "reports:read",
        issued_token_type: AT_TYPE,
      });
      expect(body).not.toHaveProperty("refresh_token");
      const claims = decodeJwt(String(body.access_token)).payload;
      expect(claims).toMatchObject({
        sub: world.user.publicId,
        aud: [DOWNSTREAM],
        act: { sub: svc.clientId },
        client_id: svc.clientId,
      });
      const original = decodeJwt(String(user.access_token)).payload;
      expect(claims.sid).toBe(original.sid);
      // el token derivado conserva el nivel de autenticación del original (no pierde el MFA)
      expect(original.acr).toBeDefined();
      expect(claims.acr).toBe(original.acr);
      expect(claims.amr).toEqual(original.amr);
      expect(claims.auth_time).toBe(original.auth_time);
    });

    it("con openid en el scope, el issuer va en aud junto a la audiencia pedida y sirve en /userinfo", async () => {
      const user = await userTokens();
      const res = await exchange(String(user.access_token), {
        scope: "openid reports:read",
      }).expect(200);
      const at = String(bodyOf(res).access_token);
      expect(decodeJwt(at).payload.aud).toEqual([DOWNSTREAM, ISSUER]);
      const info = await http().get("/userinfo").set("Authorization", `Bearer ${at}`).expect(200);
      expect(bodyOf(info).sub).toBe(world.user.publicId);
    });

    // Form crudo: `audience`/`resource` repetidos (RFC 8693 §2.1) tal como los manda un cliente real.
    const rawExchange = (client: ClientSeed, pairs: [string, string][]): request.Test =>
      http()
        .post("/oauth2/token")
        .set("Authorization", basic(client.clientId, client.secret ?? ""))
        .type("form")
        .send(new URLSearchParams(pairs).toString());

    it("varias audiencias: el token lleva todas en aud (más el issuer con openid) y sirve en /userinfo", async () => {
      const user = await userTokens();
      const res = await rawExchange(svc, [
        ["grant_type", EXCHANGE],
        ["subject_token", String(user.access_token)],
        ["subject_token_type", AT_TYPE],
        ["audience", AUDIENCE],
        ["audience", DOWNSTREAM],
        ["scope", "openid reports:read"],
      ]).expect(200);
      const at = String(bodyOf(res).access_token);
      expect(decodeJwt(at).payload.aud).toEqual([AUDIENCE, DOWNSTREAM, ISSUER]);
      const info = await http().get("/userinfo").set("Authorization", `Bearer ${at}`).expect(200);
      expect(bodyOf(info).sub).toBe(world.user.publicId);
      // `resource` y `audience` juntos: la unión de ambos
      const mixed = await rawExchange(svc, [
        ["grant_type", EXCHANGE],
        ["subject_token", String(user.access_token)],
        ["subject_token_type", AT_TYPE],
        ["resource", DOWNSTREAM],
        ["audience", AUDIENCE],
        ["scope", "reports:read"],
      ]).expect(200);
      expect(decodeJwt(String(bodyOf(mixed).access_token)).payload.aud).toEqual([
        DOWNSTREAM,
        AUDIENCE,
      ]);
    });

    it("varias audiencias: una no permitida rechaza todo; repetidas o de más son invalid_request", async () => {
      const user = await userTokens();
      const base: [string, string][] = [
        ["grant_type", EXCHANGE],
        ["subject_token", String(user.access_token)],
        ["subject_token_type", AT_TYPE],
      ];
      const foreign = await rawExchange(svc, [
        ...base,
        ["audience", DOWNSTREAM],
        ["audience", "https://evil.example.com"],
      ]).expect(400);
      expect(foreign.body).toMatchObject({ error: "invalid_target" });
      expect(foreign.body).not.toHaveProperty("access_token");
      const dup = await rawExchange(svc, [
        ...base,
        ["audience", DOWNSTREAM],
        ["audience", DOWNSTREAM],
      ]).expect(400);
      expect(dup.body).toMatchObject({ error: "invalid_request" });
      const many = Array.from({ length: 11 }, (_, i): [string, string] => [
        "audience",
        `https://a${String(i)}.example.com`,
      ]);
      expect((await rawExchange(svc, [...base, ...many]).expect(400)).body).toMatchObject({
        error: "invalid_request",
      });
      // en token-exchange solo audience/resource se repiten: un scope repetido sigue rechazado
      const scopeTwice = await rawExchange(svc, [
        ...base,
        ["scope", "openid"],
        ["scope", "reports:read"],
      ]).expect(400);
      expect(scopeTwice.body).toMatchObject({ error: "invalid_request" });
    });

    it("en otros grants un audience/resource repetido sigue siendo invalid_request", async () => {
      for (const name of ["audience", "resource"]) {
        const res = await rawExchange(svc, [
          ["grant_type", "client_credentials"],
          [name, AUDIENCE],
          [name, DOWNSTREAM],
        ]).expect(400);
        expect(res.body).toMatchObject({ error: "invalid_request" });
      }
    });

    it("con actor_token, el claim act identifica al actor", async () => {
      const user = await userTokens();
      const actor = await seedConfidential(t, world);
      const actorRes = await withAuth(actor, { grant_type: "client_credentials" }).expect(200);
      const res = await exchange(String(user.access_token), {
        actor_token: String(bodyOf(actorRes).access_token),
        actor_token_type: AT_TYPE,
      }).expect(200);
      expect(decodeJwt(String(bodyOf(res).access_token)).payload).toMatchObject({
        act: { sub: actor.clientId },
      });
    });

    it("no amplía scope, no entrega audiencias no registradas y rechaza tokens inválidos o revocados", async () => {
      const user = await userTokens();
      const subject = String(user.access_token);
      expect(
        (await exchange(subject, { scope: "reports:read admin:all" }).expect(400)).body,
      ).toMatchObject({ error: "invalid_scope" });
      expect(
        (await exchange(subject, { audience: "https://evil.example.com" }).expect(400)).body,
      ).toMatchObject({ error: "invalid_target" });
      expect((await exchange("no.es.un-token").expect(400)).body).toMatchObject({
        error: "invalid_grant",
      });
      expect(
        (await exchange(subject, { subject_token_type: "urn:x:otro" }).expect(400)).body,
      ).toMatchObject({ error: "invalid_request" });
      expect(
        (await exchange(subject, { requested_token_type: "urn:x:refresh" }).expect(400)).body,
      ).toMatchObject({ error: "invalid_request" });
      expect(
        (await exchange(subject, { actor_token: "no.es.un-token" }).expect(400)).body,
      ).toMatchObject({ error: "invalid_grant" });
      // revocado
      const own = await seedConfidential(t, world, {
        grantTypes: ["authorization_code", "refresh_token"],
        redirectUris: [APP_REDIRECT],
        scopes: ["openid", "reports:read"],
      });
      const flow = await obtainCode(t, { client: own, scope: "openid reports:read" });
      const issued = bodyOf(
        await withAuth(own, {
          grant_type: "authorization_code",
          code: flow.code,
          redirect_uri: APP_REDIRECT,
          code_verifier: flow.pkce.verifier,
        }).expect(200),
      );
      await http()
        .post("/oauth2/revoke")
        .set("Authorization", basic(own.clientId, own.secret ?? ""))
        .type("form")
        .send({ token: String(issued.access_token) })
        .expect(200);
      expect((await exchange(String(issued.access_token)).expect(400)).body).toMatchObject({
        error: "invalid_grant",
      });
    });

    it("un token de otro tenant no se intercambia", async () => {
      const user = await userTokens();
      const other = await t.prisma.tenant.create({ data: { slug: "otro", name: "Otro" } });
      const otherWorld: World = {
        tenant: { id: String(other.id), publicId: String(other.publicId), slug: "otro" },
        user: world.user,
      };
      const foreign = await seedConfidential(t, otherWorld, {
        grantTypes: [EXCHANGE],
        audiences: [AUDIENCE, DOWNSTREAM],
        scopes: ["openid"],
      });
      const res = await withAuth(foreign, {
        grant_type: EXCHANGE,
        subject_token: String(user.access_token),
        subject_token_type: AT_TYPE,
        audience: DOWNSTREAM,
      }).expect(400);
      expect(res.body).toMatchObject({ error: "invalid_grant" });
    });

    it("un JWT de un emisor registrado se canjea por un token propio con act", async () => {
      // aunque el emisor externo declare MFA, guardian no lo hereda: no sabe cómo autenticó
      const subject = await signedJwt(
        ext,
        ext.kid,
        extClaims({ acr: "urn:guardian:acr:2", amr: ["pwd", "otp"], auth_time: 1 }),
      );
      const res = await exchange(subject, {
        subject_token_type: "urn:ietf:params:oauth:token-type:jwt",
      }).expect(200);
      const claims = decodeJwt(String(bodyOf(res).access_token)).payload;
      expect(claims).toMatchObject({
        sub: world.user.publicId,
        act: { sub: svc.clientId },
        aud: [DOWNSTREAM, ISSUER], // el scope incluye openid: el issuer va en aud
      });
      expect(claims).not.toHaveProperty("acr");
      expect(claims).not.toHaveProperty("amr");
      expect(claims).not.toHaveProperty("auth_time");
    });

    it("rechaza JWT externos: firma ajena, emisor no registrado, cliente no autorizado, aud, vencido o sujeto desconocido", async () => {
      const jwt = "urn:ietf:params:oauth:token-type:jwt";
      const attempts: Promise<string>[] = [
        signedJwt(ecKeyPair(), ext.kid, extClaims()),
        signedJwt(ext, ext.kid, extClaims({ iss: "https://otro-idp.example.com" })),
        signedJwt(ext, ext.kid, extClaims({ aud: "https://otra.example.com" })),
        signedJwt(ext, ext.kid, extClaims({ exp: t.clock.nowSeconds() - 600 })),
        signedJwt(ext, ext.kid, extClaims({ sub: "desconocido" })),
      ];
      for (const subject of await Promise.all(attempts)) {
        const res = await exchange(subject, { subject_token_type: jwt }).expect(400);
        expect(res.body).toMatchObject({ error: "invalid_grant" });
      }
      const notAllowed = await seedConfidential(t, world, {
        grantTypes: [EXCHANGE],
        audiences: [DOWNSTREAM],
        scopes: ["openid"],
      });
      const res = await withAuth(notAllowed, {
        grant_type: EXCHANGE,
        subject_token: await signedJwt(ext, ext.kid, extClaims()),
        subject_token_type: jwt,
      }).expect(400);
      expect(res.body).toMatchObject({ error: "invalid_grant" });
    });
  });

  describe("jwt-bearer (RFC 7523)", () => {
    let jb: ClientSeed;
    let ext: KeyPair & { kid: string };
    beforeAll(async () => {
      jb = await seedConfidential(t, world, { grantTypes: [JWT_BEARER], scopes: ["reports:read"] });
      // Otro emisor: el del bloque anterior ya usa EXT_ISSUER para el mismo tenant.
      const key = ecKeyPair();
      await t.prisma.trustedIssuer.create({
        data: {
          tenantId: world.tenant.id,
          issuer: "https://idp2.example.com",
          jwks: { keys: [{ ...key.jwk, kid: "b1", alg: "ES256" }] },
          allowedAlgs: ["ES256"],
          allowedAudiences: [EXT_AUDIENCE],
          allowedClientIds: [jb.clientId],
        },
      });
      ext = { ...key, kid: "b1" };
    });
    const claims = (over: Record<string, unknown> = {}): Record<string, unknown> =>
      extClaims({ iss: "https://idp2.example.com", aud: ISSUER, ...over });
    const grant = (assertion: string): request.Test =>
      withAuth(jb, { grant_type: JWT_BEARER, assertion });

    it("canjea una assertion válida por un access token del usuario, sin refresh token", async () => {
      const res = await grant(await signedJwt(ext, ext.kid, claims())).expect(200);
      const body = bodyOf(res);
      expect(body).not.toHaveProperty("refresh_token");
      expect(decodeJwt(String(body.access_token)).payload).toMatchObject({
        sub: world.user.publicId,
        client_id: jb.clientId,
        scope: "reports:read",
      });
    });

    it("el jti es de un solo uso: el replay falla", async () => {
      const a = await signedJwt(ext, ext.kid, claims({ jti: "unico-1" }));
      await grant(a).expect(200);
      expect((await grant(a).expect(400)).body).toMatchObject({ error: "invalid_grant" });
    });

    it("rechaza aud incorrecta, sin jti, vencida, firma ajena, emisor no confiable y sujeto desconocido", async () => {
      const bad = await Promise.all([
        signedJwt(ext, ext.kid, claims({ aud: "https://otro.example.com" })),
        signedJwt(ext, ext.kid, claims({ aud: EXT_AUDIENCE })),
        signedJwt(ext, ext.kid, claims({ jti: undefined })),
        signedJwt(ext, ext.kid, claims({ exp: t.clock.nowSeconds() - 600 })),
        signedJwt(ecKeyPair(), ext.kid, claims()),
        signedJwt(ext, ext.kid, claims({ iss: "https://nadie.example.com" })),
        signedJwt(ext, ext.kid, claims({ sub: "nadie" })),
      ]);
      for (const assertion of bad) {
        expect((await grant(assertion).expect(400)).body).toMatchObject({ error: "invalid_grant" });
      }
    });

    it("el cliente debe estar autorizado por el emisor; un público no puede usar el grant", async () => {
      const stranger = await seedConfidential(t, world, {
        grantTypes: [JWT_BEARER],
        scopes: ["reports:read"],
      });
      const res = await withAuth(stranger, {
        grant_type: JWT_BEARER,
        assertion: await signedJwt(ext, ext.kid, claims()),
      }).expect(400);
      expect(res.body).toMatchObject({ error: "invalid_grant" });
      const pub = await seedClient(t, world, { grantTypes: [JWT_BEARER] });
      const res2 = await tokenRequest(t, {
        grant_type: JWT_BEARER,
        client_id: pub.clientId,
        assertion: await signedJwt(ext, ext.kid, claims()),
      }).expect(400);
      expect(res2.body).toMatchObject({ error: "unauthorized_client" });
    });
  });

  describe("DPoP (RFC 9449)", () => {
    it("opcional: sin prueba el token es Bearer; con prueba queda ligado (cnf.jkt) y token_type DPoP", async () => {
      const key = ecKeyPair();
      const m2m = await seedConfidential(t, world);
      const plain = bodyOf(await withAuth(m2m, { grant_type: "client_credentials" }).expect(200));
      expect(plain.token_type).toBe("Bearer");
      const proof = dpopProof(key, {
        method: "POST",
        path: "/oauth2/token",
        iat: t.clock.nowSeconds(),
      });
      const bound = bodyOf(
        await http()
          .post("/oauth2/token")
          .set("DPoP", proof)
          .set("Authorization", basic(m2m.clientId, m2m.secret ?? ""))
          .type("form")
          .send({ grant_type: "client_credentials" })
          .expect(200),
      );
      expect(bound.token_type).toBe("DPoP");
      const cnf = asObject(decodeJwt(String(bound.access_token)).payload.cnf);
      expect(String(cnf.jkt)).toMatch(/^[A-Za-z0-9_-]{43}$/);
    });

    it("dpopRequired: sin prueba, replay, htm/htu incorrectos o prueba vieja -> invalid_dpop_proof", async () => {
      const key = ecKeyPair();
      const m2m = await seedConfidential(t, world, { dpopRequired: true });
      const send = (proof?: string): request.Test => {
        const r = http()
          .post("/oauth2/token")
          .set("Authorization", basic(m2m.clientId, m2m.secret ?? ""))
          .type("form");
        return (proof === undefined ? r : r.set("DPoP", proof)).send({
          grant_type: "client_credentials",
        });
      };
      const now = t.clock.nowSeconds();
      expect((await send().expect(400)).body).toMatchObject({ error: "invalid_dpop_proof" });
      const good = dpopProof(key, { method: "POST", path: "/oauth2/token", iat: now, jti: "dp-1" });
      await send(good).expect(200);
      expect((await send(good).expect(400)).body).toMatchObject({ error: "invalid_dpop_proof" });
      for (const bad of [
        dpopProof(key, { method: "GET", path: "/oauth2/token", iat: now }),
        dpopProof(key, { method: "POST", path: "/otro", iat: now }),
        dpopProof(key, { method: "POST", path: "/oauth2/token", iat: now - 600 }),
      ]) {
        expect((await send(bad).expect(400)).body).toMatchObject({ error: "invalid_dpop_proof" });
      }
    });

    it("userinfo con token ligado: exige esquema DPoP, prueba con ath y la misma clave", async () => {
      const key = ecKeyPair();
      const flow = await obtainCode(t, { client: spa });
      const proof = dpopProof(key, {
        method: "POST",
        path: "/oauth2/token",
        iat: t.clock.nowSeconds(),
      });
      const issued = bodyOf(await redeem(t, spa, flow).set("DPoP", proof).expect(200));
      expect(issued.token_type).toBe("DPoP");
      const at = String(issued.access_token);
      const now = t.clock.nowSeconds();
      const info = (scheme: string, p?: string): request.Test => {
        const r = http().get("/userinfo").set("Authorization", `${scheme} ${at}`);
        return p === undefined ? r : r.set("DPoP", p);
      };
      await info(
        "DPoP",
        dpopProof(key, { method: "GET", path: "/userinfo", iat: now, accessToken: at }),
      ).expect(200);
      await info(
        "Bearer",
        dpopProof(key, { method: "GET", path: "/userinfo", iat: now, accessToken: at }),
      ).expect(401);
      await info("DPoP").expect(401);
      await info(
        "DPoP",
        dpopProof(ecKeyPair(), { method: "GET", path: "/userinfo", iat: now, accessToken: at }),
      ).expect(401);
      await info("DPoP", dpopProof(key, { method: "GET", path: "/userinfo", iat: now })).expect(
        401,
      );

      // el refresh token queda ligado a la misma clave
      const refresh = (p?: string): request.Test => {
        const r = tokenRequest(t, {
          grant_type: "refresh_token",
          client_id: spa.clientId,
          refresh_token: String(issued.refresh_token),
        });
        return p === undefined ? r : r.set("DPoP", p);
      };
      expect((await refresh().expect(400)).body).toMatchObject({ error: "invalid_grant" });
      expect(
        (
          await refresh(
            dpopProof(ecKeyPair(), {
              method: "POST",
              path: "/oauth2/token",
              iat: t.clock.nowSeconds(),
            }),
          ).expect(400)
        ).body,
      ).toMatchObject({ error: "invalid_grant" });
      await refresh(
        dpopProof(key, { method: "POST", path: "/oauth2/token", iat: t.clock.nowSeconds() }),
      ).expect(200);
    });
  });

  describe("introspección y revocación (RFC 7662 / 7009)", () => {
    let web: ClientSeed;
    beforeAll(async () => {
      web = await seedConfidential(t, world, {
        grantTypes: ["authorization_code", "refresh_token"],
        redirectUris: [APP_REDIRECT],
        scopes: ["openid", "reports:read"],
      });
    });
    async function webTokens(): Promise<Record<string, unknown>> {
      const flow = await obtainCode(t, { client: web, scope: "openid reports:read" });
      return bodyOf(
        await withAuth(web, {
          grant_type: "authorization_code",
          code: flow.code,
          redirect_uri: APP_REDIRECT,
          code_verifier: flow.pkce.verifier,
        }).expect(200),
      );
    }
    const introspect = (c: ClientSeed, token: string): request.Test =>
      http()
        .post("/oauth2/introspect")
        .set("Authorization", basic(c.clientId, c.secret ?? ""))
        .type("form")
        .send({ token });

    it("introspección de access y refresh tokens; desconocidos devuelven active=false", async () => {
      const tokens = await webTokens();
      const at = bodyOf(await introspect(web, String(tokens.access_token)).expect(200));
      expect(at).toMatchObject({
        active: true,
        client_id: web.clientId,
        sub: world.user.publicId,
        token_type: "Bearer",
        scope: "openid reports:read",
        iss: ISSUER,
      });
      const rt = bodyOf(await introspect(web, String(tokens.refresh_token)).expect(200));
      expect(rt).toMatchObject({
        active: true,
        token_type: "refresh_token",
        client_id: web.clientId,
      });
      expect(bodyOf(await introspect(web, "basura").expect(200))).toEqual({ active: false });
      expect(bodyOf(await introspect(web, `grt1_${"B".repeat(43)}`).expect(200))).toEqual({
        active: false,
      });
    });

    it("exige cliente confidencial autenticado; un público o sin credenciales recibe 401", async () => {
      const tokens = await webTokens();
      await http()
        .post("/oauth2/introspect")
        .type("form")
        .send({ token: String(tokens.access_token) })
        .expect(401);
      await http()
        .post("/oauth2/introspect")
        .type("form")
        .send({ token: String(tokens.access_token), client_id: spa.clientId })
        .expect(401);
    });

    it("no revela tokens de otro tenant (active=false)", async () => {
      const tokens = await webTokens();
      const other = await t.prisma.tenant.create({
        data: { slug: `t-${String(Math.random()).slice(2, 8)}`, name: "X" },
      });
      const foreign = await seedConfidential(t, {
        tenant: { id: String(other.id), publicId: String(other.publicId), slug: "x" },
        user: world.user,
      });
      expect(bodyOf(await introspect(foreign, String(tokens.access_token)).expect(200))).toEqual({
        active: false,
      });
    });

    it("revocar un access token lo invalida en introspección y userinfo; solo su cliente puede revocarlo", async () => {
      const tokens = await webTokens();
      const at = String(tokens.access_token);
      const stranger = await seedConfidential(t, world);
      await http()
        .post("/oauth2/revoke")
        .set("Authorization", basic(stranger.clientId, stranger.secret ?? ""))
        .type("form")
        .send({ token: at })
        .expect(200);
      expect(bodyOf(await introspect(web, at).expect(200)).active).toBe(true);
      await http()
        .post("/oauth2/revoke")
        .set("Authorization", basic(web.clientId, web.secret ?? ""))
        .type("form")
        .send({ token: at })
        .expect(200);
      expect(bodyOf(await introspect(web, at).expect(200))).toEqual({ active: false });
      await http().get("/userinfo").set("Authorization", `Bearer ${at}`).expect(401);
    });

    it("revocar el refresh revoca la familia y la sesión; revocar algo desconocido responde 200", async () => {
      const tokens = await webTokens();
      const revoke = (token: string): request.Test =>
        http()
          .post("/oauth2/revoke")
          .set("Authorization", basic(web.clientId, web.secret ?? ""))
          .type("form")
          .send({ token });
      await revoke(String(tokens.refresh_token)).expect(200);
      expect(bodyOf(await introspect(web, String(tokens.access_token)).expect(200))).toEqual({
        active: false,
      });
      expect(bodyOf(await introspect(web, String(tokens.refresh_token)).expect(200))).toEqual({
        active: false,
      });
      await revoke("desconocido").expect(200);
      await revoke(`grt1_${"C".repeat(43)}`).expect(200);
    });
  });

  describe("userinfo y logout", () => {
    it("userinfo devuelve claims según el scope; sin token 401 con WWW-Authenticate; POST también", async () => {
      const tokens = await userTokens(spa, "openid profile email");
      const res = await http()
        .get("/userinfo")
        .set("Authorization", `Bearer ${String(tokens.access_token)}`)
        .expect(200);
      expect(res.body).toEqual({
        sub: world.user.publicId,
        email: "ana@example.com",
        email_verified: true,
        name: "Ana",
      });
      const minimal = await userTokens(spa, "openid");
      const bare = await http()
        .post("/userinfo")
        .set("Authorization", `Bearer ${String(minimal.access_token)}`)
        .expect(200);
      expect(bare.body).toEqual({ sub: world.user.publicId });
      const none = await http().get("/userinfo").expect(401);
      expect(none.headers["www-authenticate"]).toMatch(/^Bearer/);
      await http().get("/userinfo").set("Authorization", "Bearer basura").expect(401);
    });

    it("un access token vencido no pasa userinfo", async () => {
      const tokens = await userTokens(spa, "openid");
      t.clock.advanceSeconds(1000);
      await http()
        .get("/userinfo")
        .set("Authorization", `Bearer ${String(tokens.access_token)}`)
        .expect(401);
    });

    it("RP-initiated logout con id_token_hint revoca la sesión y redirige solo a URIs registradas", async () => {
      const tokens = await userTokens(spa, "openid");
      const hint = String(tokens.id_token);
      const before = (await sessionRevokedReasons(t)).length;
      const res = await http()
        .get("/oauth2/logout")
        .query({
          id_token_hint: hint,
          post_logout_redirect_uri: "https://app.example.com/",
          state: "s9",
        })
        .expect(302);
      expect((await sessionRevokedReasons(t)).slice(before)).toEqual(["logout"]);
      expect(String(res.headers.location)).toBe("https://app.example.com/?state=s9");
      await http()
        .get("/userinfo")
        .set("Authorization", `Bearer ${String(tokens.access_token)}`)
        .expect(401);
      // URI no registrada: va a la pantalla de login-ui
      const t2 = await userTokens(spa, "openid");
      const res2 = await http()
        .get("/oauth2/logout")
        .query({
          id_token_hint: String(t2.id_token),
          post_logout_redirect_uri: "https://evil.example.com/",
        })
        .expect(302);
      expect(String(res2.headers.location)).toBe(`${LOGIN_UI_ORIGIN}/logout`);
    });

    it("sin id_token_hint o con uno alterado no hay efectos (anti logout forzado)", async () => {
      const tokens = await userTokens(spa, "openid");
      const res = await http().get("/oauth2/logout").expect(302);
      expect(String(res.headers.location)).toBe(`${LOGIN_UI_ORIGIN}/logout`);
      const tampered = `${String(tokens.id_token).slice(0, -3)}AAA`;
      await http().get("/oauth2/logout").query({ id_token_hint: tampered }).expect(302);
      await http()
        .get("/userinfo")
        .set("Authorization", `Bearer ${String(tokens.access_token)}`)
        .expect(200);
    });
  });

  it("los endpoints no registran secretos ni tokens en los logs", async () => {
    const logged: string[] = [];
    const capture = (m: unknown): void => void logged.push(String(m));
    t.app.useLogger({ log: capture, warn: capture, error: capture });
    const m2m = await seedConfidential(t, world);
    const res = await withAuth(m2m, { grant_type: "client_credentials" }).expect(200);
    await withAuth(m2m, { grant_type: "client_credentials", scope: "x" }).expect(400);
    await http()
      .post("/oauth2/token")
      .set("Authorization", basic(m2m.clientId, "gcs1_" + "Z".repeat(43)))
      .type("form")
      .send({ grant_type: "client_credentials" })
      .expect(401);
    await t.app
      .get(await import("../../src/modules/audit/audit.service").then((m) => m.AuditService))
      .verifyScope(`tenant:${world.tenant.publicId}`);
    const all = logged.join("\n");
    expect(all).not.toContain(String(bodyOf(res).access_token));
    expect(all).not.toContain(m2m.secret ?? "unreachable");
    expect(all).not.toContain("ZZZZZZZZ");
  });
});
