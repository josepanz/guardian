// API Client unificado (e2e, sin base ni Redis): los 4 modos (basic, api_key, client_credentials y
// signed) con sus negativos — IP fuera de la lista, scope faltante, cliente suspendido, perfil que
// exige IP, modo no permitido y anti-enumeración (mismo código y cuerpo para un id inexistente) —,
// la caché positiva de 60 s con su invalidación, el rate limit por cliente y `lastUsedAt` con throttle.
import { createPublicKey, generateKeyPairSync, randomBytes } from "node:crypto";
import { Body, Controller, Get, Post } from "@nestjs/common";
import { akpJwkFromSeed, mldsa65GenerateSeed, type GrsSignKey } from "@josepanz/guardian-core";
import { CurrentClient, type ClientPrincipal } from "../../src/common/auth/client-principal";
import {
  ClientAuth,
  RequireAnyScope,
  RequireScopes,
  anyOf,
} from "../../src/common/decorators/client-auth.decorator";
import { ClientSecretService } from "../../src/modules/api-clients/client-secret.service";
import { api, tokenFor } from "../support/admin-fixtures";
import {
  HOST,
  basicAuth,
  call,
  createClient,
  grsHeaders,
  hmacKeyOf,
  m2mToken,
  seedApiWorld,
  signedCall,
  whoami,
  type ApiWorld,
} from "../support/api-client-fixtures";
import { createTestApp, type TestApp } from "../support/app";
import { bodyOf } from "../support/http";

@Controller("test")
class TestRoutes {
  @Get("all")
  @ClientAuth()
  @RequireScopes("a:read", "b:read")
  all(@CurrentClient() c: ClientPrincipal): unknown {
    return { ok: true, scopes: c.scopes };
  }

  @Get("any")
  @ClientAuth()
  @RequireAnyScope("a:read", "b:read")
  any(): unknown {
    return { ok: true };
  }

  @Get("signed-only")
  @ClientAuth({ modes: ["signed"] })
  signedOnly(): unknown {
    return { ok: true };
  }

  @Get("backoffice")
  @ClientAuth({ profile: "backoffice" })
  backoffice(): unknown {
    return { ok: true };
  }

  @Get("either")
  @anyOf({ permissions: ["api-clients:read"] })
  either(): unknown {
    return { ok: true };
  }

  @Post("echo")
  @ClientAuth({ modes: ["signed"] })
  echo(@Body() body: Record<string, unknown>): unknown {
    return { echoed: body };
  }
}

interface Secrets {
  readonly clientId: string;
  readonly secret: string | undefined;
}

const basicOf = (c: Secrets): { headers: Record<string, string> } => ({
  headers: { Authorization: basicAuth(c.clientId, String(c.secret)) },
});

describe("API Client unificado: los 4 modos (e2e, sin base)", () => {
  let t: TestApp;
  let w: ApiWorld;

  beforeAll(async () => {
    t = await createTestApp({ THROTTLE_LIMIT: "100000", TRUSTED_PROXIES: "127.0.0.1" }, [
      TestRoutes,
    ]);
    w = await seedApiWorld(t);
  });
  afterAll(async () => {
    await t.app.close();
  });
  // Algunos tests mueven el reloj: el token de administración se renueva antes de cada uno.
  beforeEach(async () => {
    await w.refresh();
  });

  const patch = (id: string, body: Record<string, unknown>) =>
    w.admin.patch(`${w.base}/api-clients/${id}`, body);
  const setStatus = (id: string, s: string, reason = "motivo de prueba") =>
    w.admin.post(`${w.base}/api-clients/${id}/status`, { status: s, reason });

  describe("basic", () => {
    it("autentica con Basic: identidad, modo y scopes; el secreto se muestra una sola vez", async () => {
      const c = await createClient(w, {
        allowedAuthModes: ["basic"],
        scopes: ["portal:read", "credentials:read"],
      });
      expect(c.secret).toMatch(/^gcs1_[A-Za-z0-9_-]{43}$/);
      const read = await w.admin.get(`${w.base}/api-clients/${c.id}`).expect(200);
      expect(JSON.stringify(read.body)).not.toContain(String(c.secret));
      const res = await whoami(t, basicOf(c)).expect(200);
      expect(bodyOf(res)).toMatchObject({
        clientId: c.clientId,
        mode: "basic",
        scopes: ["portal:read", "credentials:read"],
        tenantId: w.adminTenant.tenant.publicId,
      });
    });

    it("rechaza un secreto equivocado, uno malformado y credenciales ausentes (401 genérico)", async () => {
      const c = await createClient(w, { allowedAuthModes: ["basic"], scopes: ["portal:read"] });
      const bad: Record<string, string>[] = [
        { Authorization: basicAuth(c.clientId, `gcs1_${"A".repeat(43)}`) },
        { Authorization: basicAuth(c.clientId, "no-es-un-secreto") },
        { Authorization: `Basic ${Buffer.from("sin-dos-puntos").toString("base64")}` },
        {},
      ];
      for (const headers of bad) await whoami(t, { headers }).expect(401);
    });

    it("IP fuera de la lista: 403; dentro: 200; un X-Forwarded-For de un origen no confiable se ignora", async () => {
      const c = await createClient(w, {
        allowedAuthModes: ["basic"],
        scopes: ["portal:read"],
        allowedIps: ["203.0.113.0/24", "2001:db8::/32"],
      });
      const who = basicOf(c);
      await whoami(t, { ...who, ip: "203.0.113.9" }).expect(200);
      await whoami(t, { ...who, ip: "2001:db8::7" }).expect(200);
      await whoami(t, { ...who, ip: "198.51.100.1" }).expect(403);
      await whoami(t, who).expect(403); // sin XFF: la IP real es la de loopback

      // Sin proxies de confianza, el XFF no se toma: la IP real es la del socket.
      const strict = await createTestApp({ THROTTLE_LIMIT: "100000" });
      try {
        const sw = await seedApiWorld(strict);
        const sc = await createClient(sw, {
          allowedAuthModes: ["basic"],
          scopes: ["portal:read"],
          allowedIps: ["203.0.113.0/24"],
        });
        await whoami(strict, { ...basicOf(sc), ip: "203.0.113.9" }).expect(403);
      } finally {
        await strict.app.close();
      }
    });

    it("scope faltante: 403 en una ruta con scopes; con el scope, 200", async () => {
      const without = await createClient(w, {
        allowedAuthModes: ["basic"],
        scopes: ["portal:read"],
      });
      const withScope = await createClient(w, {
        allowedAuthModes: ["basic"],
        scopes: ["credentials:read"],
      });
      await call(t, "get", "/v1/credentials/revocations", basicOf(without)).expect(403);
      await call(t, "get", "/v1/credentials/revocations", basicOf(withScope)).expect(200);
    });

    it("@RequireScopes exige todos, @RequireAnyScope basta con uno y el comodín dominio:* cubre", async () => {
      const both = await createClient(w, {
        allowedAuthModes: ["basic"],
        scopes: ["a:read", "b:read"],
      });
      const one = await createClient(w, { allowedAuthModes: ["basic"], scopes: ["a:read"] });
      const wild = await createClient(w, { allowedAuthModes: ["basic"], scopes: ["a:*", "b:*"] });
      await call(t, "get", "/test/all", basicOf(both)).expect(200);
      await call(t, "get", "/test/all", basicOf(one)).expect(403);
      await call(t, "get", "/test/any", basicOf(one)).expect(200);
      await call(t, "get", "/test/all", basicOf(wild)).expect(200);
    });

    it("cliente suspendido: 401 al instante aunque la verificación esté en caché; reactivado vuelve a andar", async () => {
      const c = await createClient(w, { allowedAuthModes: ["basic"], scopes: ["portal:read"] });
      await whoami(t, basicOf(c)).expect(200);
      await whoami(t, basicOf(c)).expect(200); // ahora está en caché
      await setStatus(c.id, "suspended").expect(200);
      await whoami(t, basicOf(c)).expect(401);
      const read = bodyOf(await w.admin.get(`${w.base}/api-clients/${c.id}`).expect(200));
      expect(read).toMatchObject({
        status: "suspended",
        statusReason: "motivo de prueba",
        statusChangedBy: `user:${w.adminTenant.admin.publicId}`,
      });
      await setStatus(c.id, "active").expect(200);
      await whoami(t, basicOf(c)).expect(200);
      await setStatus(c.id, "revoked").expect(200);
      await whoami(t, basicOf(c)).expect(401);
      await setStatus(c.id, "active").expect(409); // revocar es terminal
    });

    it("suspender o revocar exige motivo", async () => {
      const c = await createClient(w, { allowedAuthModes: ["basic"], scopes: ["portal:read"] });
      await w.admin
        .post(`${w.base}/api-clients/${c.id}/status`, { status: "suspended" })
        .expect(422);
    });

    it("modo no permitido: un secreto válido con `basic` deshabilitado es 403", async () => {
      const c = await createClient(w, {
        allowedAuthModes: ["basic", "api_key"],
        scopes: ["portal:read"],
      });
      await whoami(t, basicOf(c)).expect(200);
      await patch(c.id, { allowedAuthModes: ["api_key"] }).expect(200);
      await whoami(t, basicOf(c)).expect(403);
    });

    it("la ruta puede limitar los modos que acepta (@ClientAuth({ modes }))", async () => {
      const c = await createClient(w, { allowedAuthModes: ["basic"], scopes: ["portal:read"] });
      await call(t, "get", "/test/signed-only", basicOf(c)).expect(401);
    });

    it("anti-enumeración: id inexistente, secreto equivocado y cliente suspendido responden igual", async () => {
      const real = await createClient(w, { allowedAuthModes: ["basic"], scopes: ["portal:read"] });
      const susp = await createClient(w, { allowedAuthModes: ["basic"], scopes: ["portal:read"] });
      await setStatus(susp.id, "suspended").expect(200);
      const fresh = `gcs1_${"B".repeat(43)}`;
      const tries = [
        basicAuth("ac_inexistente", fresh),
        basicAuth(real.clientId, fresh),
        basicAuth(susp.clientId, String(susp.secret)),
      ];
      const shapes = [];
      for (const Authorization of tries) {
        const r = await whoami(t, { headers: { Authorization } });
        shapes.push({
          status: r.status,
          body: { ...bodyOf(r), traceId: undefined },
          www: r.headers["www-authenticate"],
          type: r.headers["content-type"],
        });
      }
      expect(shapes.map((s) => s.status)).toEqual([401, 401, 401]);
      expect(shapes[0]).toEqual(shapes[1]);
      expect(shapes[1]).toEqual(shapes[2]);
    });

    it("un id inexistente gasta la misma consulta y el mismo HMAC que un secreto equivocado", async () => {
      const secrets = t.app.get(ClientSecretService);
      const verify = jest.spyOn(secrets, "verify");
      const real = await createClient(w, { allowedAuthModes: ["basic"], scopes: ["portal:read"] });
      const secret = `gcs1_${"C".repeat(43)}`;
      await whoami(t, { headers: { Authorization: basicAuth(real.clientId, secret) } }).expect(401);
      await whoami(t, { headers: { Authorization: basicAuth("ac_no-existe", secret) } }).expect(
        401,
      );
      expect(verify).toHaveBeenCalledTimes(2);
      verify.mockRestore();
    });

    it("caché positiva de 60 s: la segunda request no recalcula el HMAC y a los 61 s sí", async () => {
      const secrets = t.app.get(ClientSecretService);
      const c = await createClient(w, { allowedAuthModes: ["basic"], scopes: ["portal:read"] });
      const verify = jest.spyOn(secrets, "verify");
      await whoami(t, basicOf(c)).expect(200);
      await whoami(t, basicOf(c)).expect(200);
      expect(verify).toHaveBeenCalledTimes(1);
      t.clock.advanceSeconds(61);
      await whoami(t, basicOf(c)).expect(200);
      expect(verify).toHaveBeenCalledTimes(2);
      verify.mockRestore();
    });

    it("lastUsedAt se actualiza como mucho una vez por minuto", async () => {
      const c = await createClient(w, { allowedAuthModes: ["basic"], scopes: ["portal:read"] });
      const read = async (): Promise<unknown> =>
        bodyOf(await w.admin.get(`${w.base}/api-clients/${c.id}`)).lastUsedAt;
      expect(await read()).toBeNull();
      await whoami(t, basicOf(c)).expect(200);
      const first = await read();
      expect(first).toEqual(t.clock.nowDate().toISOString());
      t.clock.advanceSeconds(30);
      await whoami(t, basicOf(c)).expect(200);
      expect(await read()).toEqual(first);
      t.clock.advanceSeconds(31);
      await whoami(t, basicOf(c)).expect(200);
      expect(await read()).toEqual(t.clock.nowDate().toISOString());
    });

    it("cliente vencido: 401", async () => {
      const c = await createClient(w, {
        allowedAuthModes: ["basic"],
        scopes: ["portal:read"],
        expiresAt: new Date(t.clock.nowDate().getTime() + 3_600_000).toISOString(),
      });
      await whoami(t, basicOf(c)).expect(200);
      t.clock.advanceSeconds(7200);
      await whoami(t, basicOf(c)).expect(401);
    });
  });

  describe("perfiles (ClientProfile) con herencia", () => {
    it("perfil que exige IP: no se puede crear sin allowlist (422) y con ella funciona", async () => {
      const bad = await createClient(
        w,
        {
          profileId: w.profiles.backoffice,
          allowedAuthModes: ["signed"],
          scopes: ["backoffice:read"],
        },
        422,
      );
      expect(JSON.stringify(bad.body)).toContain("IP_REQUIRED");
      const ok = await createClient(w, {
        profileId: w.profiles.backoffice,
        allowedAuthModes: ["signed"],
        scopes: ["backoffice:read"],
        allowedIps: ["203.0.113.0/24"],
      });
      expect(ok.apiKey).toBeDefined();
    });

    it("un perfil que exige IP: editar para vaciar la allowlist es relajar y se rechaza", async () => {
      const c = await createClient(w, {
        profileId: w.profiles.backoffice,
        allowedAuthModes: ["signed"],
        scopes: ["backoffice:read"],
        allowedIps: ["203.0.113.0/24"],
      });
      const key = hmacKeyOf(String(c.apiKey));
      await signedCall(
        t,
        { kid: String(c.kid), key, target: "/v1/client/whoami" },
        "203.0.113.5",
      ).expect(200);
      await patch(c.id, { allowedIps: [] }).expect(422);
    });

    it("solo se puede endurecer: modos, scopes, rate limit, burst y vencimiento por encima del perfil se rechazan", async () => {
      const farFuture = new Date(t.clock.nowDate().getTime() + 400 * 86_400_000).toISOString();
      const cases: Record<string, unknown>[] = [
        { allowedAuthModes: ["basic"], scopes: ["portal:read"] }, // basic no está en `integrator`
        { allowedAuthModes: ["api_key"], scopes: ["x:read"], rateLimitPerMinute: 121 },
        { allowedAuthModes: ["api_key"], scopes: ["x:read"], burst: 21 },
        { allowedAuthModes: ["api_key"], scopes: ["x:read"], expiresAt: farFuture },
      ];
      for (const body of cases) {
        await createClient(w, { profileId: w.profiles.integrator, ...body }, 422);
      }
      // `bff` solo concede portal:*; otro dominio se rechaza y uno dentro del comodín, no.
      await createClient(
        w,
        { profileId: w.profiles.bff, allowedAuthModes: ["basic"], scopes: ["other:read"] },
        422,
      );
      const ok = await createClient(w, {
        profileId: w.profiles.bff,
        allowedAuthModes: ["basic"],
        scopes: ["portal:read"],
      });
      expect(ok.secret).toBeDefined();
    });

    it("hereda del perfil lo que no se indica: el integrador recibe vencimiento de 365 días", async () => {
      const c = await createClient(w, {
        profileId: w.profiles.integrator,
        scopes: ["reports:read"],
      });
      const read = bodyOf(await w.admin.get(`${w.base}/api-clients/${c.id}`).expect(200));
      expect(read).toMatchObject({
        profile: "integrator",
        allowedAuthModes: ["api_key", "signed"],
        rateLimitPerMinute: 120,
        burst: 20,
      });
      const days =
        (new Date(String(read.expiresAt)).getTime() - t.clock.nowDate().getTime()) / 86_400_000;
      expect(Math.round(days)).toBe(365);
    });

    it("endurecer un perfil afecta a sus clientes; uno que dejaría clientes fuera de política se rechaza", async () => {
      const created = bodyOf(
        await w.admin
          .post(`${w.base}/client-profiles`, {
            name: "tmp",
            allowedAuthModes: ["basic", "api_key"],
            rateLimitPerMinute: 100,
          })
          .expect(201),
      );
      const c = await createClient(w, {
        profileId: String(created.id),
        allowedAuthModes: ["basic"],
        scopes: ["portal:read"],
        rateLimitPerMinute: 90,
      });
      await whoami(t, basicOf(c)).expect(200);
      const url = `${w.base}/client-profiles/${String(created.id)}`;
      await w.admin.patch(url, { rateLimitPerMinute: 50 }).expect(422); // el cliente tiene 90
      await w.admin.patch(url, { rateLimitPerMinute: 95 }).expect(200); // 90 <= 95
      await w.admin.patch(url, { allowedAuthModes: ["api_key"] }).expect(422); // dejaría fuera a basic
      await w.admin.delete(url).expect(409); // tiene clientes
    });

    it("@ClientAuth({ profile }): solo pasan los clientes con ese perfil", async () => {
      const back = await createClient(w, {
        profileId: w.profiles.backoffice,
        allowedAuthModes: ["signed"],
        scopes: ["backoffice:read"],
        allowedIps: ["203.0.113.0/24"],
      });
      const other = await createClient(w, {
        allowedAuthModes: ["api_key"],
        scopes: ["portal:read"],
      });
      await signedCall(
        t,
        { kid: String(back.kid), key: hmacKeyOf(String(back.apiKey)), target: "/test/backoffice" },
        "203.0.113.5",
      ).expect(200);
      await call(t, "get", "/test/backoffice", {
        headers: { "x-api-key": String(other.apiKey) },
      }).expect(403);
    });
  });

  describe("api_key", () => {
    it("autentica con x-api-key (GAK-1) y rechaza alterada, con otro secreto y malformada", async () => {
      const c = await createClient(w, { allowedAuthModes: ["api_key"], scopes: ["portal:read"] });
      const key = String(c.apiKey);
      expect(key).toMatch(/^gdn_live_[0-9A-Za-z]{17}_[0-9A-Za-z]{43}_[0-9A-Za-z]{6}$/);
      const ok = await whoami(t, { headers: { "x-api-key": key } }).expect(200);
      expect(bodyOf(ok)).toMatchObject({ mode: "api_key", clientId: c.clientId });
      const tampered = `${key.slice(0, -8)}AAAAAAAA`;
      await whoami(t, { headers: { "x-api-key": tampered } }).expect(401);
      const wrongSecret = key.replace(/_[0-9A-Za-z]{43}_/, `_${"0".repeat(43)}_`);
      await whoami(t, { headers: { "x-api-key": wrongSecret } }).expect(401);
      await whoami(t, { headers: { "x-api-key": "no-es-una-key" } }).expect(401);
    });

    it("una key revocada deja de valer al instante (caché invalidada por el feed)", async () => {
      const c = await createClient(w, { allowedAuthModes: ["api_key"], scopes: ["portal:read"] });
      const who = { headers: { "x-api-key": String(c.apiKey) } };
      await whoami(t, who).expect(200);
      await whoami(t, who).expect(200);
      await w.admin
        .post(`${w.base}/api-clients/${c.id}/credentials/${String(c.kid)}/revoke`, {
          reason: "filtrada",
        })
        .expect(204);
      await whoami(t, who).expect(401);
    });

    it("modo no permitido: una API key válida con api_key deshabilitado es 403", async () => {
      const c = await createClient(w, {
        allowedAuthModes: ["api_key", "basic"],
        scopes: ["portal:read"],
      });
      const who = { headers: { "x-api-key": String(c.apiKey) } };
      await whoami(t, who).expect(200);
      await patch(c.id, { allowedAuthModes: ["basic"] }).expect(200);
      await whoami(t, who).expect(403);
    });

    it("IP fuera de la lista: 403", async () => {
      const c = await createClient(w, {
        allowedAuthModes: ["api_key"],
        scopes: ["portal:read"],
        allowedIps: ["203.0.113.0/24"],
      });
      const who = { headers: { "x-api-key": String(c.apiKey) } };
      await whoami(t, { ...who, ip: "198.51.100.9" }).expect(403);
      await whoami(t, { ...who, ip: "203.0.113.9" }).expect(200);
    });

    it("más de una credencial a la vez es ambiguo: 401", async () => {
      const c = await createClient(w, {
        allowedAuthModes: ["api_key", "basic"],
        scopes: ["portal:read"],
      });
      await whoami(t, {
        headers: {
          "x-api-key": String(c.apiKey),
          Authorization: basicAuth(c.clientId, String(c.secret)),
        },
      }).expect(401);
    });
  });

  describe("client_credentials", () => {
    const cc = (extra: Record<string, unknown> = {}): Promise<Secrets & { id: string }> =>
      createClient(w, {
        allowedAuthModes: ["client_credentials"],
        scopes: ["portal:read", "credentials:read"],
        tokenAuthMethod: "client_secret_basic",
        ...extra,
      });

    it("emite un token en /oauth2/token y después solo se usa el JWT (sin tocar el secreto)", async () => {
      const c = await cc();
      const token = await m2mToken(t, c.clientId, String(c.secret));
      const verify = jest.spyOn(t.app.get(ClientSecretService), "verify");
      const res = await whoami(t, { headers: { Authorization: `Bearer ${token}` } }).expect(200);
      expect(bodyOf(res)).toMatchObject({
        mode: "client_credentials",
        clientId: c.clientId,
        scopes: ["portal:read", "credentials:read"],
      });
      expect(verify).not.toHaveBeenCalled();
      verify.mockRestore();
    });

    it("un token de usuario o uno inválido no sirven como cliente", async () => {
      const userToken = await tokenFor(t, w.adminTenant.admin, w.adminTenant.tenant, {
        audience: t.config.clientApi.audience,
      });
      await whoami(t, { headers: { Authorization: `Bearer ${userToken}` } }).expect(401);
      await whoami(t, {
        headers: { Authorization: "Bearer no.es.jwt.valido.0123456789" },
      }).expect(401);
    });

    it("cliente suspendido: el token existente deja de servir y el token endpoint no emite uno nuevo", async () => {
      const c = await cc();
      const token = await m2mToken(t, c.clientId, String(c.secret));
      const who = { headers: { Authorization: `Bearer ${token}` } };
      await whoami(t, who).expect(200);
      await setStatus(c.id, "suspended").expect(200);
      await whoami(t, who).expect(401);
      await expect(m2mToken(t, c.clientId, String(c.secret))).rejects.toThrow();
    });

    it("IP fuera de la lista: el token endpoint no emite (aplica la misma allowlist)", async () => {
      const c = await cc({ allowedIps: ["203.0.113.0/24"] });
      await expect(m2mToken(t, c.clientId, String(c.secret))).rejects.toThrow();
    });

    it("modo no permitido: un token válido con client_credentials deshabilitado es 403", async () => {
      const c = await cc({ allowedAuthModes: ["client_credentials", "basic"] });
      const token = await m2mToken(t, c.clientId, String(c.secret));
      await patch(c.id, { allowedAuthModes: ["basic"] }).expect(200);
      await whoami(t, { headers: { Authorization: `Bearer ${token}` } }).expect(403);
    });

    it("el JWT se acota a los scopes vigentes del cliente", async () => {
      const c = await cc({ scopes: ["a:read", "b:read"] });
      const token = await m2mToken(t, c.clientId, String(c.secret));
      const who = { headers: { Authorization: `Bearer ${token}` } };
      await call(t, "get", "/test/all", who).expect(200);
      await patch(c.id, { scopes: ["a:read"] }).expect(200);
      await call(t, "get", "/test/all", who).expect(403);
    });
  });

  describe("signed (GRS-1)", () => {
    it("HMAC con una credencial GAK-1: la firma vale, el cuerpo alterado no", async () => {
      const c = await createClient(w, { allowedAuthModes: ["signed"], scopes: ["portal:read"] });
      const key = hmacKeyOf(String(c.apiKey));
      const kid = String(c.kid);
      const ok = await signedCall(t, { kid, key, target: "/v1/client/whoami?b=2&a=1" }).expect(200);
      expect(bodyOf(ok)).toMatchObject({ mode: "signed", clientId: c.clientId });
      const body = JSON.stringify({ importe: 10 });
      const echo = await signedCall(t, {
        kid,
        key,
        method: "POST",
        target: "/test/echo",
        body,
      }).expect(201);
      expect(bodyOf(echo).echoed).toEqual({ importe: 10 });
      // El header firmado para un cuerpo no sirve con otro.
      const headers = grsHeaders(t, { kid, key, method: "POST", target: "/test/echo", body });
      await call(t, "post", "/test/echo", { headers }, JSON.stringify({ importe: 99 })).expect(401);
    });

    it("rechaza otra clave, un kid inexistente y un método alterado", async () => {
      const c = await createClient(w, { allowedAuthModes: ["signed"], scopes: ["portal:read"] });
      const other = await createClient(w, {
        allowedAuthModes: ["signed"],
        scopes: ["portal:read"],
      });
      const kid = String(c.kid);
      const target = "/v1/client/whoami";
      await signedCall(t, { kid, key: hmacKeyOf(String(other.apiKey)), target }).expect(401);
      await signedCall(t, { kid: "no-existe", key: hmacKeyOf(String(c.apiKey)), target }).expect(
        401,
      );
      // Firmado como GET y enviado como POST a la misma ruta.
      const echo = "/test/echo";
      const headers = grsHeaders(t, { kid, key: hmacKeyOf(String(c.apiKey)), target: echo });
      await call(t, "post", echo, { headers }, "").expect(401);
    });

    it("IP fuera de la lista: 403; cliente suspendido: 401; modo no permitido: 403", async () => {
      const c = await createClient(w, {
        allowedAuthModes: ["signed", "api_key"],
        scopes: ["portal:read"],
        allowedIps: ["203.0.113.0/24"],
      });
      const g = {
        kid: String(c.kid),
        key: hmacKeyOf(String(c.apiKey)),
        target: "/v1/client/whoami",
      };
      await signedCall(t, g, "198.51.100.1").expect(403);
      await signedCall(t, g, "203.0.113.2").expect(200);
      await patch(c.id, { allowedAuthModes: ["api_key"] }).expect(200);
      await signedCall(t, g, "203.0.113.2").expect(403);
      await patch(c.id, { allowedAuthModes: ["api_key", "signed"] }).expect(200);
      await setStatus(c.id, "suspended").expect(200);
      await signedCall(t, g, "203.0.113.2").expect(401);
    });

    it("GAK-1A: ES256, Ed25519 y ML-DSA-65 con clave pública registrada (sin secreto compartido)", async () => {
      const es = generateKeyPairSync("ec", { namedCurve: "P-256" });
      const ed = generateKeyPairSync("ed25519");
      const seed = mldsa65GenerateSeed();
      const cases: {
        jwk: Record<string, unknown>;
        key: GrsSignKey;
        wrong: GrsSignKey;
        alg: string;
      }[] = [
        {
          jwk: createPublicKey(es.privateKey).export({ format: "jwk" }),
          key: { alg: "es256", privateKey: es.privateKey },
          wrong: {
            alg: "es256",
            privateKey: generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey,
          },
          alg: "ES256",
        },
        {
          jwk: createPublicKey(ed.privateKey).export({ format: "jwk" }),
          key: { alg: "ed25519", privateKey: ed.privateKey },
          wrong: { alg: "ed25519", privateKey: generateKeyPairSync("ed25519").privateKey },
          alg: "EdDSA",
        },
        {
          jwk: { ...akpJwkFromSeed(seed, "pq-1", false) },
          key: { alg: "mldsa65", seed },
          wrong: { alg: "mldsa65", seed: mldsa65GenerateSeed() },
          alg: "ML-DSA-65",
        },
      ];
      for (const { jwk, key, wrong, alg } of cases) {
        const c = await createClient(w, {
          allowedAuthModes: ["signed"],
          scopes: ["portal:read"],
          publicJwk: jwk,
        });
        const issued = bodyOf({ body: c.body.credentials });
        const pk = bodyOf({ body: issued.publicKey });
        expect(pk.alg).toBe(alg);
        expect(c.apiKey).toBeUndefined(); // no hay secreto compartido
        const kid = String(pk.kid);
        await signedCall(t, { kid, key, target: "/v1/client/whoami" }).expect(200);
        await signedCall(t, { kid, key: wrong, target: "/v1/client/whoami" }).expect(401);
      }
    });

    it("rechaza registrar una clave con parte privada o un punto fuera de la curva", async () => {
      const priv = generateKeyPairSync("ed25519").privateKey.export({ format: "jwk" });
      const res = await createClient(
        w,
        { allowedAuthModes: ["signed"], scopes: ["portal:read"], publicJwk: priv },
        422,
      );
      expect(JSON.stringify(res.body)).toContain("PRIVATE_KEY_PRESENT");
      const bogus = {
        kty: "EC",
        crv: "P-256",
        x: randomBytes(32).toString("base64url"),
        y: randomBytes(32).toString("base64url"),
      };
      await createClient(
        w,
        { allowedAuthModes: ["signed"], scopes: ["portal:read"], publicJwk: bogus },
        422,
      );
    });
  });

  describe("rate limit por cliente", () => {
    it("responde 429 con Retry-After al superar rateLimit + burst y se repone en la ventana siguiente", async () => {
      const c = await createClient(w, {
        allowedAuthModes: ["basic"],
        scopes: ["portal:read"],
        rateLimitPerMinute: 3,
        burst: 1,
      });
      for (let i = 0; i < 4; i++) await whoami(t, basicOf(c)).expect(200);
      const limited = await whoami(t, basicOf(c)).expect(429);
      expect(Number(limited.headers["retry-after"])).toBeGreaterThan(0);
      // Otro cliente no se ve afectado.
      const other = await createClient(w, { allowedAuthModes: ["basic"], scopes: ["portal:read"] });
      await whoami(t, basicOf(other)).expect(200);
      t.clock.advanceSeconds(60);
      await whoami(t, basicOf(c)).expect(200);
    });
  });

  describe("anyOf(userJwt, client)", () => {
    it("acepta un usuario con permisos o un API Client; ninguna identidad es 401", async () => {
      const userToken = await tokenFor(t, w.adminTenant.admin, w.adminTenant.tenant);
      await api(t, userToken).get("/test/either").expect(200);
      await call(t, "get", "/test/either", {}).expect(401);
      const c = await createClient(w, {
        allowedAuthModes: ["basic", "client_credentials"],
        scopes: ["portal:read"],
        tokenAuthMethod: "client_secret_basic",
      });
      await call(t, "get", "/test/either", basicOf(c)).expect(200);
      const m2m = await m2mToken(t, c.clientId, String(c.secret));
      await call(t, "get", "/test/either", { headers: { Authorization: `Bearer ${m2m}` } }).expect(
        200,
      );
    });
  });

  describe("aislamiento por tenant", () => {
    it("el estado de un cliente de otro tenant (o inexistente) es 404", async () => {
      const c = await createClient(w, {
        allowedAuthModes: ["basic"],
        scopes: ["credentials:read"],
      });
      const res = await call(t, "get", "/v1/credentials/status?clientId=ac_ajeno", basicOf(c));
      expect(res.status).toBe(404);
      expect(HOST).toBe("api.example.com");
    });
  });
});
