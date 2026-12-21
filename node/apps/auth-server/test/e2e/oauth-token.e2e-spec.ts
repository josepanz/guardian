// /oauth2/token: authorization_code, client_credentials, refresh_token y sesión BFF (e2e, sin base).
import { generateApiKey } from "@josepanz/guardian-core";
import request from "supertest";
import { KeyRingService } from "../../src/core/crypto/key-ring.service";
import { createTestApp, type TestApp } from "../support/app";
import { bodyOf } from "../support/http";
import {
  APP_ORIGIN,
  ASSERTION_TYPE,
  AUDIENCE,
  ISSUER,
  basic,
  clientAssertion,
  cookiesOf,
  decodeJwt,
  newPkce,
  obtainCode,
  redeem,
  seedClient,
  seedClientJwk,
  seedConfidential,
  seedWorld,
  tokenRequest,
  verifyAccessToken,
  type ClientSeed,
  type World,
} from "../support/oauth-fixtures";

/** Eventos `session.revoked` del outbox (20a), del más viejo al más nuevo. */
function sessionRevokedReasons(t: TestApp): string[] {
  return t.prisma.webhookEvent.rows
    .filter((e) => e.type === "session.revoked")
    .map((e) => String((e.payload as Record<string, unknown>).reason));
}

describe("endpoint de token (e2e, sin base)", () => {
  let t: TestApp;
  let world: World;
  let spa: ClientSeed;
  const reasons = (): string[] => sessionRevokedReasons(t);

  beforeAll(async () => {
    t = await createTestApp({ THROTTLE_LIMIT: "5000" });
    world = await seedWorld(t);
    await t.prisma.webhookEndpoint.create({
      data: {
        tenantId: world.tenant.id,
        endpointId: "wh_token",
        name: "Sesiones",
        url: "https://hooks.example.com/in",
        events: ["session.revoked"],
        status: "active",
        deletedAt: null,
      },
    });
    spa = await seedClient(t, world);
  });
  afterAll(async () => {
    await t.app.close();
  });

  const http = (): ReturnType<typeof request> => request(t.app.getHttpServer());

  async function login(client: ClientSeed = spa, extra: { scope?: string; nonce?: string } = {}) {
    const flow = await obtainCode(t, { client, ...extra });
    const res = await redeem(t, client, flow).expect(200);
    return { flow, body: bodyOf(res), res };
  }

  describe("authorization_code", () => {
    it("emite access token at+jwt con los claims de TOKENS §1, refresh opaco e id_token", async () => {
      const { body, res } = await login(spa, { nonce: "n-123" });
      expect(res.headers["cache-control"]).toBe("no-store");
      expect(res.headers.pragma).toBe("no-cache");
      expect(body).toMatchObject({
        token_type: "Bearer",
        expires_in: 600,
        scope: "openid profile email",
      });
      const at = String(body.access_token);
      expect(decodeJwt(at).header).toMatchObject({ typ: "at+jwt", alg: "ES256" });
      const claims = await verifyAccessToken(t, at, AUDIENCE);
      expect(claims).toMatchObject({
        iss: ISSUER,
        sub: world.user.publicId,
        tid: world.tenant.publicId,
        client_id: spa.clientId,
        scope: "openid profile email",
        amr: ["pwd"],
      });
      expect(claims.aud).toEqual([AUDIENCE, ISSUER]);
      expect(typeof claims.sid).toBe("string");
      expect(typeof claims.jti).toBe("string");
      expect(String(body.refresh_token)).toMatch(/^grt1_[A-Za-z0-9_-]{43}$/);
      const id = decodeJwt(String(body.id_token));
      expect(id.header.typ).toBe("JWT");
      expect(id.payload).toMatchObject({
        iss: ISSUER,
        aud: spa.clientId,
        sub: world.user.publicId,
        nonce: "n-123",
        email: "ana@example.com",
      });
    });

    it("el código es de un solo uso: el reuso falla y revoca lo ya emitido (refresh y access)", async () => {
      const flow = await obtainCode(t, { client: spa });
      const first = bodyOf(await redeem(t, spa, flow).expect(200));
      const before = reasons().length;
      const second = await redeem(t, spa, flow).expect(400);
      expect(second.body).toMatchObject({ error: "invalid_grant" });
      expect(reasons().slice(before)).toEqual(["reuse_detected"]); // session.revoked del reuso de código
      const refreshed = await tokenRequest(t, {
        grant_type: "refresh_token",
        client_id: spa.clientId,
        refresh_token: String(first.refresh_token),
      }).expect(400);
      expect(refreshed.body).toMatchObject({ error: "invalid_grant" });
      await http()
        .get("/userinfo")
        .set("Authorization", `Bearer ${String(first.access_token)}`)
        .expect(401);
    });

    it("dos canjes concurrentes: gana exactamente uno", async () => {
      const flow = await obtainCode(t, { client: spa });
      const results = await Promise.all([redeem(t, spa, flow), redeem(t, spa, flow)]);
      expect(results.map((r) => r.status).sort()).toEqual([200, 400]);
    });

    it("PKCE: verifier incorrecto, ausente o de otro flujo -> invalid_grant / invalid_request", async () => {
      const flow = await obtainCode(t, { client: spa });
      const bad = await redeem(t, spa, { code: flow.code, pkce: newPkce() }).expect(400);
      expect(bad.body).toMatchObject({ error: "invalid_grant" });
      const noVerifier = await tokenRequest(t, {
        grant_type: "authorization_code",
        client_id: spa.clientId,
        code: flow.code,
        redirect_uri: "https://app.example.com/callback",
      }).expect(400);
      expect(noVerifier.body).toMatchObject({ error: "invalid_request" });
      // el código sigue vivo tras un verifier malo: el flujo legítimo se completa
      await redeem(t, spa, flow).expect(200);
    });

    it("redirect_uri distinto del autorizado, código vencido y código de otro cliente -> invalid_grant", async () => {
      const flow = await obtainCode(t, { client: spa });
      await redeem(t, spa, flow, { redirect_uri: "https://app.example.com/otro" }).expect(400);
      const other = await seedClient(t, world);
      await redeem(t, other, flow).expect(400);
      t.clock.advanceSeconds(61);
      const expired = await redeem(t, spa, flow).expect(400);
      expect(expired.body).toMatchObject({ error: "invalid_grant" });
    });

    it("grants prohibidos (password, implicit) y desconocidos: unsupported_grant_type", async () => {
      for (const grant_type of ["password", "implicit", "otro"]) {
        const res = await tokenRequest(t, {
          grant_type,
          client_id: spa.clientId,
          username: "ana@example.com",
          password: "x",
        }).expect(400);
        expect(res.body).toMatchObject({ error: "unsupported_grant_type" });
      }
    });

    it("un cliente sin el grant habilitado recibe unauthorized_client", async () => {
      const res = await tokenRequest(t, {
        grant_type: "client_credentials",
        client_id: spa.clientId,
      }).expect(400);
      expect(res.body).toMatchObject({ error: "unauthorized_client" });
      const noExchange = await seedConfidential(t, world);
      const ex = await http()
        .post("/oauth2/token")
        .set("Authorization", basic(noExchange.clientId, noExchange.secret ?? ""))
        .type("form")
        .send({
          grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
          subject_token: "x",
          subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
        })
        .expect(400);
      expect(ex.body).toMatchObject({ error: "unauthorized_client" });
    });
  });

  describe("client_credentials y autenticación de clientes", () => {
    let m2m: ClientSeed;
    beforeAll(async () => {
      m2m = await seedConfidential(t, world);
    });
    const cc = (extra: Record<string, string> = {}): Record<string, string> => ({
      grant_type: "client_credentials",
      ...extra,
    });

    it("client_secret_basic: token con sub = client_id, aud del cliente, sin refresh ni id_token", async () => {
      const res = await http()
        .post("/oauth2/token")
        .set("Authorization", basic(m2m.clientId, m2m.secret ?? ""))
        .type("form")
        .send(cc({ scope: "reports:read" }))
        .expect(200);
      const body = bodyOf(res);
      expect(body).toMatchObject({ token_type: "Bearer", scope: "reports:read" });
      expect(body).not.toHaveProperty("refresh_token");
      expect(body).not.toHaveProperty("id_token");
      const claims = await verifyAccessToken(t, String(body.access_token), AUDIENCE);
      expect(claims).toMatchObject({
        sub: m2m.clientId,
        client_id: m2m.clientId,
        scope: "reports:read",
      });
      expect(claims).not.toHaveProperty("sid");
    });

    it("client_secret_post con un cliente registrado así", async () => {
      const post = await seedConfidential(t, world, {
        tokenEndpointAuthMethod: "client_secret_post",
      });
      await tokenRequest(
        t,
        cc({ client_id: post.clientId, client_secret: post.secret ?? "" }),
      ).expect(200);
      // método distinto del registrado (basic) -> 401
      await http()
        .post("/oauth2/token")
        .set("Authorization", basic(post.clientId, post.secret ?? ""))
        .type("form")
        .send(cc())
        .expect(401);
    });

    it("rechaza secreto incorrecto, cliente inexistente y secreto mal formado con el MISMO 401", async () => {
      const attempts = [
        basic(m2m.clientId, "gcs1_" + "A".repeat(43)),
        basic("no-existe", "gcs1_" + "A".repeat(43)),
        basic(m2m.clientId, "basura"),
      ];
      const bodies: unknown[] = [];
      for (const auth of attempts) {
        const res = await http()
          .post("/oauth2/token")
          .set("Authorization", auth)
          .type("form")
          .send(cc())
          .expect(401);
        expect(res.headers["www-authenticate"]).toMatch(/^Basic/);
        bodies.push(res.body);
      }
      expect(bodies[0]).toEqual(bodies[1]);
      expect(bodies[0]).toEqual(bodies[2]);
      expect(bodies[0]).toMatchObject({ error: "invalid_client" });
    });

    it("más de un método de autenticación en la misma solicitud: invalid_request", async () => {
      const res = await http()
        .post("/oauth2/token")
        .set("Authorization", basic(m2m.clientId, m2m.secret ?? ""))
        .type("form")
        .send(cc({ client_id: m2m.clientId, client_secret: m2m.secret ?? "" }))
        .expect(400);
      expect(res.body).toMatchObject({ error: "invalid_request" });
    });

    it("scope fuera de lo registrado: invalid_scope; audiencia ajena: invalid_target", async () => {
      const auth = basic(m2m.clientId, m2m.secret ?? "");
      const scope = await http()
        .post("/oauth2/token")
        .set("Authorization", auth)
        .type("form")
        .send(cc({ scope: "admin:all" }))
        .expect(400);
      expect(scope.body).toMatchObject({ error: "invalid_scope" });
      const aud = await http()
        .post("/oauth2/token")
        .set("Authorization", auth)
        .type("form")
        .send(cc({ resource: "https://evil.example.com" }))
        .expect(400);
      expect(aud.body).toMatchObject({ error: "invalid_target" });
    });

    it("un token con aud incorrecta no sirve en /userinfo (exige el issuer en aud)", async () => {
      const res = await http()
        .post("/oauth2/token")
        .set("Authorization", basic(m2m.clientId, m2m.secret ?? ""))
        .type("form")
        .send(cc())
        .expect(200);
      await http()
        .get("/userinfo")
        .set("Authorization", `Bearer ${String(bodyOf(res).access_token)}`)
        .expect(401);
      await expect(
        verifyAccessToken(t, String(bodyOf(res).access_token), "https://otra.example.com"),
      ).rejects.toMatchObject({ code: "BAD_AUDIENCE" });
    });

    it("un secreto con gracia vencida o un cliente suspendido no autentican", async () => {
      const graced = await seedConfidential(t, world);
      await t.prisma.clientSecret.updateMany({
        where: { clientId: graced.id },
        data: { graceUntil: new Date(t.clock.nowDate().getTime() - 1000) },
      });
      await http()
        .post("/oauth2/token")
        .set("Authorization", basic(graced.clientId, graced.secret ?? ""))
        .type("form")
        .send(cc())
        .expect(401);
      const suspended = await seedConfidential(t, world, { status: "suspended" });
      await http()
        .post("/oauth2/token")
        .set("Authorization", basic(suspended.clientId, suspended.secret ?? ""))
        .type("form")
        .send(cc())
        .expect(401);
    });

    it("un cliente público no puede usar client_credentials", async () => {
      const pub = await seedClient(t, world, { grantTypes: ["client_credentials"] });
      const res = await tokenRequest(t, cc({ client_id: pub.clientId })).expect(400);
      expect(res.body).toMatchObject({ error: "unauthorized_client" });
    });

    describe("private_key_jwt", () => {
      let client: ClientSeed;
      let key: Awaited<ReturnType<typeof seedClientJwk>>;
      beforeAll(async () => {
        client = await seedConfidential(t, world, { tokenEndpointAuthMethod: "private_key_jwt" });
        key = await seedClientJwk(t, client);
      });
      const send = (assertion: string): request.Test =>
        tokenRequest(t, cc({ client_assertion_type: ASSERTION_TYPE, client_assertion: assertion }));

      it("acepta una assertion válida", async () => {
        const res = await send(await clientAssertion(key, client, t)).expect(200);
        expect(bodyOf(res).token_type).toBe("Bearer");
      });
      it("rechaza el replay del mismo jti", async () => {
        const a = await clientAssertion(key, client, t, { jti: "jti-fijo-1" });
        await send(a).expect(200);
        await send(a).expect(401);
      });
      it("rechaza aud incorrecta, iss/sub ajenos, vencida, firmada con otra clave y vida excesiva", async () => {
        const now = t.clock.nowSeconds();
        const other = await seedClientJwk(
          t,
          await seedConfidential(t, world, { tokenEndpointAuthMethod: "private_key_jwt" }),
        );
        for (const bad of [
          await clientAssertion(key, client, t, { aud: "https://otro.example.com" }),
          await clientAssertion(key, client, t, { sub: "otro" }),
          await clientAssertion(key, client, t, { iat: now - 600, exp: now - 300 }),
          await clientAssertion(key, client, t, { exp: now + 3600 }),
          await clientAssertion({ ...other, kid: "k1" }, client, t),
        ]) {
          const res = await send(bad).expect(401);
          expect(res.body).toMatchObject({ error: "invalid_client" });
        }
      });
    });

    describe("gak1_api_key", () => {
      it("autentica con una API key GAK-1 válida en x-api-key y rechaza las alteradas", async () => {
        const client = await seedConfidential(t, world, {
          tokenEndpointAuthMethod: "gak1_api_key",
        });
        const ring = t.app.get(KeyRingService).ring;
        const apiClient = await t.prisma.apiClient.create({
          data: {
            tenantId: world.tenant.id,
            consumerId: world.tenant.id,
            clientId: "api-client-1",
            name: "Integrador",
            oauthClientId: client.id,
            allowedAuthModes: ["client_credentials"],
          },
        });
        const key = generateApiKey(ring, {
          version: ring.activeVersion(),
          tenant: world.tenant.publicId,
          client: "api-client-1",
          generation: 1,
          env: "test",
        });
        await t.prisma.apiCredential.create({
          data: {
            apiClientId: apiClient.id,
            kind: "api_key_derived",
            kid: key.kid,
            env: "test",
            masterKeyVersion: ring.activeVersion(),
            generation: 1,
            hint: key.hint,
          },
        });
        const ok = await http()
          .post("/oauth2/token")
          .set("x-api-key", key.key)
          .type("form")
          .send(cc())
          .expect(200);
        expect(bodyOf(ok).token_type).toBe("Bearer");
        const tampered = `${key.key.slice(0, -8)}AAAAAAAA`;
        await http()
          .post("/oauth2/token")
          .set("x-api-key", tampered)
          .type("form")
          .send(cc())
          .expect(401);
        await t.prisma.apiClient.updateMany({
          where: { clientId: "api-client-1" },
          data: { status: "suspended" },
        });
        await http()
          .post("/oauth2/token")
          .set("x-api-key", key.key)
          .type("form")
          .send(cc())
          .expect(401);
      });
    });
  });

  describe("refresh_token", () => {
    const refresh = (
      client: ClientSeed,
      token: string,
      extra: Record<string, string> = {},
    ): request.Test =>
      tokenRequest(t, {
        grant_type: "refresh_token",
        client_id: client.clientId,
        refresh_token: token,
        ...extra,
      });

    it("rota el refresh token en cada uso y emite un access token nuevo con el mismo sid", async () => {
      const { body } = await login();
      const r1 = bodyOf(await refresh(spa, String(body.refresh_token)).expect(200));
      expect(r1.refresh_token).not.toBe(body.refresh_token);
      const sid = (await verifyAccessToken(t, String(body.access_token), AUDIENCE)).sid;
      expect((await verifyAccessToken(t, String(r1.access_token), AUDIENCE)).sid).toBe(sid);
      await refresh(spa, String(r1.refresh_token)).expect(200);
    });

    it("el reuso de un refresh ya rotado falla y revoca la familia entera (incluido el token nuevo)", async () => {
      const { body } = await login();
      const r1 = bodyOf(await refresh(spa, String(body.refresh_token)).expect(200));
      const before = reasons().length;
      const reuse = await refresh(spa, String(body.refresh_token)).expect(400);
      expect(reuse.body).toMatchObject({ error: "invalid_grant" });
      expect(reasons().slice(before)).toEqual(["reuse_detected"]); // session.revoked del reuso de refresh
      await refresh(spa, String(r1.refresh_token)).expect(400);
      // el access token ligado a la sesión revocada tampoco pasa userinfo
      await http()
        .get("/userinfo")
        .set("Authorization", `Bearer ${String(r1.access_token)}`)
        .expect(401);
    });

    it("dos refresh concurrentes con el mismo token: gana uno solo y la familia queda revocada", async () => {
      const { body } = await login();
      const token = String(body.refresh_token);
      const results = await Promise.all([refresh(spa, token), refresh(spa, token)]);
      expect(results.map((r) => r.status).sort()).toEqual([200, 400]);
      const winner = results.find((r) => r.status === 200);
      await refresh(spa, String(bodyOf(winner ?? results[0]).refresh_token)).expect(400);
    });

    it("no permite ampliar el scope, ni usar el token de otro cliente, ni uno inexistente", async () => {
      const { body } = await login();
      const widen = await refresh(spa, String(body.refresh_token), {
        scope: "openid reports:read admin:x",
      }).expect(400);
      expect(widen.body).toMatchObject({ error: "invalid_scope" });
      const narrowed = bodyOf(
        await refresh(spa, String(body.refresh_token), { scope: "openid" }).expect(200),
      );
      expect(narrowed.scope).toBe("openid");
      const other = await seedClient(t, world);
      await refresh(other, String(narrowed.refresh_token)).expect(400);
      await refresh(spa, `grt1_${"A".repeat(43)}`).expect(400);
      await refresh(spa, "no-es-un-refresh").expect(400);
    });

    it("vence por inactividad y por TTL absoluto", async () => {
      const idle = await seedClient(t, world, { refreshIdleTtlSeconds: 100 });
      const { body } = await login(idle);
      t.clock.advanceSeconds(101);
      await refresh(idle, String(body.refresh_token)).expect(400);

      const abs = await seedClient(t, world, { refreshAbsoluteTtlSeconds: 300 });
      const a = await login(abs);
      t.clock.advanceSeconds(200);
      const r = bodyOf(await refresh(abs, String(a.body.refresh_token)).expect(200));
      t.clock.advanceSeconds(150);
      await refresh(abs, String(r.refresh_token)).expect(400);
    });
  });

  describe("sesión BFF (cookies __Host-gdn_at y __Secure-gdn_rt)", () => {
    let bff: ClientSeed;
    beforeAll(async () => {
      bff = await seedClient(t, world, { cookieSession: true });
    });

    async function bffLogin() {
      const flow = await obtainCode(t, { client: bff });
      const res = await redeem(t, bff, flow).expect(200);
      const cookies = cookiesOf(res);
      const at = cookies.find((c) => c.startsWith("__Host-gdn_at="));
      const rt = cookies.find((c) => c.startsWith("__Secure-gdn_rt="));
      return { res, cookies, at: at ?? "", rt: rt ?? "", csrf: String(bodyOf(res).csrf_token) };
    }
    const pair = (c: string): string => c.split(";")[0] ?? "";

    it("los tokens van solo en cookies con los atributos de TOKENS §3; el cuerpo no trae tokens", async () => {
      const { res, at, rt, csrf } = await bffLogin();
      expect(at).toMatch(
        /^__Host-gdn_at=[A-Za-z0-9._~-]+; Path=\/; Max-Age=600; Secure; HttpOnly; SameSite=Strict$/,
      );
      expect(rt).toMatch(
        /^__Secure-gdn_rt=grt1_[A-Za-z0-9_-]{43}; Path=\/oauth2\/token; Max-Age=\d+; Secure; HttpOnly; SameSite=Strict$/,
      );
      const body = bodyOf(res);
      expect(body).not.toHaveProperty("access_token");
      expect(body).not.toHaveProperty("refresh_token");
      expect(body).not.toHaveProperty("id_token");
      expect(csrf.split(".")).toHaveLength(2);
      expect(JSON.stringify(body)).not.toContain(pair(at).split("=")[1] ?? "x");
    });

    it("el refresh por cookie exige CSRF y Origin, y un intento rechazado NO consume el token", async () => {
      const { at, rt, csrf } = await bffLogin();
      const cookie = `${pair(rt)}; ${pair(at)}`;
      const send = (): request.Test =>
        http()
          .post("/oauth2/token")
          .set("Cookie", cookie)
          .type("form")
          .send({ grant_type: "refresh_token", client_id: bff.clientId });
      // sin CSRF
      await send().set("Origin", APP_ORIGIN).expect(403);
      // Origin inválido y null
      await send().set("Origin", "https://evil.example.com").set("X-CSRF-Token", csrf).expect(403);
      await send().set("Origin", "null").set("X-CSRF-Token", csrf).expect(403);
      // sin Origin ni same-origin
      await send().set("X-CSRF-Token", csrf).expect(403);
      // CSRF alterado
      await send()
        .set("Origin", APP_ORIGIN)
        .set("X-CSRF-Token", `${csrf.slice(0, -2)}AA`)
        .expect(403);
      // refresh en el cuerpo para un cliente BFF: no se acepta
      await http()
        .post("/oauth2/token")
        .type("form")
        .send({
          grant_type: "refresh_token",
          client_id: bff.clientId,
          refresh_token: pair(rt).split("=")[1] ?? "",
        })
        .expect(400);
      // el token sigue intacto: ahora sí, con todo en regla
      const ok = await send().set("Origin", APP_ORIGIN).set("X-CSRF-Token", csrf).expect(200);
      expect(cookiesOf(ok).some((c) => c.startsWith("__Secure-gdn_rt="))).toBe(true);
      expect(bodyOf(ok)).not.toHaveProperty("refresh_token");
    });

    it("el token CSRF es de esa sesión: el de otra sesión se rechaza y /v1/session/csrf lo entrega", async () => {
      const a = await bffLogin();
      const b = await bffLogin();
      const send = (c: typeof a, csrf: string): request.Test =>
        http()
          .post("/oauth2/token")
          .set("Cookie", pair(c.rt))
          .set("Origin", APP_ORIGIN)
          .set("X-CSRF-Token", csrf)
          .type("form")
          .send({ grant_type: "refresh_token", client_id: bff.clientId });
      await send(a, b.csrf).expect(403);
      const fresh = await http().get("/v1/session/csrf").set("Cookie", pair(a.at)).expect(200);
      await send(a, String(bodyOf(fresh).csrfToken)).expect(200);
      await http().get("/v1/session/csrf").expect(401);
    });

    it("userinfo acepta la cookie de acceso (lectura) y el logout BFF exige CSRF, revoca y borra las cookies", async () => {
      const { at, rt, csrf } = await bffLogin();
      const cookie = `${pair(rt)}; ${pair(at)}`;
      await http().get("/userinfo").set("Cookie", pair(at)).expect(200);
      await http()
        .post("/oauth2/logout")
        .set("Cookie", cookie)
        .set("Origin", APP_ORIGIN)
        .expect(403);
      await http()
        .post("/oauth2/logout")
        .set("Cookie", cookie)
        .set("Origin", "https://evil.example.com")
        .set("X-CSRF-Token", csrf)
        .expect(403);
      const before = reasons().length;
      const out = await http()
        .post("/oauth2/logout")
        .set("Cookie", cookie)
        .set("Origin", APP_ORIGIN)
        .set("X-CSRF-Token", csrf)
        .expect(204);
      expect(reasons().slice(before)).toEqual(["logout"]); // session.revoked del logout BFF
      const cleared = cookiesOf(out);
      expect(cleared.some((c) => c.startsWith("__Host-gdn_at=;") && c.includes("Max-Age=0"))).toBe(
        true,
      );
      expect(
        cleared.some((c) => c.startsWith("__Secure-gdn_rt=;") && c.includes("Max-Age=0")),
      ).toBe(true);
      await http().get("/userinfo").set("Cookie", pair(at)).expect(401);
      await http()
        .post("/oauth2/token")
        .set("Cookie", pair(rt))
        .set("Origin", APP_ORIGIN)
        .set("X-CSRF-Token", csrf)
        .type("form")
        .send({ grant_type: "refresh_token", client_id: bff.clientId })
        .expect(400);
    });
  });
});
