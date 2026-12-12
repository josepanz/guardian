// POST /v1/credentials/verify (spec/CREDENTIAL-VERIFY.md), e2e sin base ni Redis. Un resource server
// (cliente con el scope `credentials:verify`) verifica API key GAK-1, Basic `gcs1_` y GRS-1; todo
// rechazo de la credencial es el mismo `{ active: false }`; aislamiento por tenant, IP, modos,
// rotación, revocación, caché_ttl, presupuesto de rechazos y que la credencial no queda en la auditoría.
import { signRequest } from "@josepanz/guardian-core";
import {
  basicAuth,
  call,
  createClient,
  hmacKeyOf,
  seedApiWorld,
  type ApiWorld,
  type CreatedClient,
} from "../support/api-client-fixtures";
import { createTestApp, type TestApp } from "../support/app";
import { bodyOf } from "../support/http";

describe("credentials/verify (e2e, sin base)", () => {
  let t: TestApp;
  let w: ApiWorld;
  let rs: CreatedClient;
  let rsHeaders: Record<string, string>;

  beforeAll(async () => {
    t = await createTestApp({ THROTTLE_LIMIT: "100000", TRUSTED_PROXIES: "127.0.0.1" });
    w = await seedApiWorld(t);
    rs = await createClient(w, {
      name: "resource-server",
      allowedAuthModes: ["basic"],
      scopes: ["credentials:verify", "credentials:read"],
    });
    rsHeaders = { Authorization: basicAuth(rs.clientId, String(rs.secret)) };
  });
  afterAll(async () => {
    await t.app.close();
  });
  beforeEach(async () => {
    await w.refresh();
  });

  const verify = (body: unknown, headers: Record<string, string> = rsHeaders) =>
    call(t, "post", "/v1/credentials/verify", { headers }, JSON.stringify(body));
  const withKey = (key: string, extra: Record<string, unknown> = {}) =>
    verify({ type: "api_key", credential: key, ...extra });
  const basicToken = (c: CreatedClient): string =>
    Buffer.from(`${c.clientId}:${String(c.secret)}`).toString("base64");
  const newClient = (body: Record<string, unknown> = {}) =>
    createClient(w, {
      allowedAuthModes: ["api_key", "basic", "signed"],
      scopes: ["reports:read", "reports:write"],
      ...body,
    });

  const grs = (c: CreatedClient, over: { ts?: number; target?: string; key?: string } = {}) => {
    const signed = signRequest({
      kid: String(c.kid),
      key: hmacKeyOf(over.key ?? String(c.apiKey)),
      request: {
        method: "POST",
        target: over.target ?? "/v1/items?b=2&a=1",
        headers: [
          ["host", "api.example.com"],
          ["content-type", "application/json"],
        ],
        body: Buffer.from('{"a":1}'),
      },
      signedHeaders: ["host", "content-type"],
      ts: over.ts ?? t.clock.nowSeconds(),
    });
    return {
      type: "grs1",
      kid: String(c.kid),
      scheme: "GRS1-HMAC-SHA256",
      canonical: signed.canonical,
      signature: signed.signature,
    };
  };

  describe("credenciales válidas", () => {
    it("API key: devuelve el principal, kid, exp null y cache_ttl", async () => {
      const c = await newClient();
      const res = await withKey(String(c.apiKey)).expect(200);
      expect(res.headers["cache-control"]).toBe("no-store");
      expect(bodyOf(res)).toEqual({
        active: true,
        type: "api_key",
        client_id: c.clientId,
        sub: c.clientId,
        tenant: w.adminTenant.tenant.publicId,
        scopes: ["reports:read", "reports:write"],
        status: "active",
        kid: c.kid,
        exp: null,
        cache_ttl: 60,
      });
    });

    it("Basic: principal sin kid", async () => {
      const c = await newClient();
      const body = bodyOf(await verify({ type: "basic", credential: basicToken(c) }).expect(200));
      expect(body).toMatchObject({
        active: true,
        type: "basic",
        client_id: c.clientId,
        cache_ttl: 60,
      });
      expect(body).not.toHaveProperty("kid");
    });

    it("GRS-1 con canonical, kid y firma: nunca se cachea y el nonce es de un solo uso", async () => {
      const c = await newClient();
      const input = grs(c);
      const body = bodyOf(await verify(input).expect(200));
      expect(body).toMatchObject({ active: true, type: "grs1", kid: c.kid, cache_ttl: 0 });
      expect(bodyOf(await verify(input).expect(200))).toEqual({ active: false }); // replay
    });

    it("el exp y el cache_ttl se acotan al vencimiento del cliente", async () => {
      const soon = new Date(t.clock.nowSeconds() * 1000 + 20_000).toISOString();
      const c = await newClient({ expiresAt: soon });
      const body = bodyOf(await withKey(String(c.apiKey)).expect(200));
      expect(body.exp).toBe(Math.floor(Date.parse(soon) / 1000));
      expect(body.cache_ttl).toBe(20);
      t.clock.advanceSeconds(21);
      await w.refresh();
      expect(bodyOf(await withKey(String(c.apiKey)).expect(200))).toEqual({ active: false });
    });
  });

  describe("rechazos: todos son el mismo { active: false }", () => {
    it("secreto equivocado, cliente inexistente, key falsa con CRC válido y malformadas", async () => {
      const c = await newClient();
      const fake = `${String(c.apiKey).slice(0, -6)}AAAAAA`;
      const bodies = [
        await verify({
          type: "basic",
          credential: Buffer.from(`${c.clientId}:gcs1_${"A".repeat(43)}`).toString("base64"),
        }),
        await verify({
          type: "basic",
          credential: Buffer.from(`no-existe:gcs1_${"A".repeat(43)}`).toString("base64"),
        }),
        await verify({
          type: "basic",
          credential: Buffer.from("sin-dos-puntos").toString("base64"),
        }),
        await withKey(fake),
        await withKey("gdn_live_basura"),
      ];
      for (const r of bodies) {
        expect(r.status).toBe(200);
        expect(bodyOf(r)).toEqual({ active: false });
      }
    });

    it("revocada, suspendida y generación anterior fuera de la gracia", async () => {
      const revoked = await newClient();
      const suspended = await newClient();
      const rotated = await newClient();
      await w.admin
        .post(`${w.base}/api-clients/${revoked.id}/credentials/${String(revoked.kid)}/revoke`, {})
        .expect(204);
      await w.admin
        .post(`${w.base}/api-clients/${suspended.id}/status`, {
          status: "suspended",
          reason: "prueba",
        })
        .expect(200);
      await w.admin
        .post(`${w.base}/api-clients/${rotated.id}/credentials/${String(rotated.kid)}/rotate`, {
          graceSeconds: 0,
        })
        .expect(200);
      for (const c of [revoked, suspended, rotated]) {
        expect(bodyOf(await withKey(String(c.apiKey)).expect(200))).toEqual({ active: false });
      }
      expect(
        bodyOf(await verify({ type: "basic", credential: basicToken(suspended) }).expect(200)),
      ).toEqual({
        active: false,
      });
    });

    it("una verificación cacheada deja de valer apenas se revoca (invalidación por el feed)", async () => {
      const c = await newClient();
      await withKey(String(c.apiKey)).expect(200);
      await withKey(String(c.apiKey)).expect(200);
      await w.admin
        .post(`${w.base}/api-clients/${c.id}/status`, { status: "suspended", reason: "prueba" })
        .expect(200);
      expect(bodyOf(await withKey(String(c.apiKey)).expect(200))).toEqual({ active: false });
    });

    it("GRS-1: firma alterada, ts fuera de skew, kid desconocido y esquema distinto", async () => {
      const c = await newClient();
      const good = grs(c);
      const cases = [
        {
          ...good,
          signature: `${good.signature.slice(0, 5)}${good.signature[5] === "A" ? "B" : "A"}${good.signature.slice(6)}`,
        },
        grs(c, { ts: t.clock.nowSeconds() - 400 }),
        { ...good, kid: "kid-que-no-existe" },
        { ...good, scheme: "GRS1-ED25519", signature: `${good.signature}${good.signature}` },
        grs(c, { key: String((await newClient()).apiKey) }), // firmada con la clave de otra key
      ];
      for (const input of cases) {
        expect(bodyOf(await verify(input).expect(200))).toEqual({ active: false });
      }
    });

    it("modo no habilitado en el cliente", async () => {
      const c = await newClient();
      await w.admin
        .patch(`${w.base}/api-clients/${c.id}`, { allowedAuthModes: ["basic"] })
        .expect(200);
      expect(bodyOf(await withKey(String(c.apiKey)).expect(200))).toEqual({ active: false });
      expect(
        bodyOf(await verify({ type: "basic", credential: basicToken(c) }).expect(200)),
      ).toMatchObject({
        active: true,
      });
    });

    it("allowedIps: dentro, fuera y sin client_ip", async () => {
      const c = await newClient({ allowedIps: ["203.0.113.0/24"] });
      const key = String(c.apiKey);
      expect(bodyOf(await withKey(key, { client_ip: "203.0.113.9" }).expect(200))).toMatchObject({
        active: true,
      });
      expect(bodyOf(await withKey(key, { client_ip: "198.51.100.1" }).expect(200))).toEqual({
        active: false,
      });
      expect(bodyOf(await withKey(key).expect(200))).toEqual({ active: false });
    });

    it("cliente de OTRO tenant: el mismo rechazo genérico", async () => {
      const other = await seedApiWorld(t, "otro");
      const foreign = await createClient(other, {
        allowedAuthModes: ["api_key"],
        scopes: ["reports:read"],
      });
      expect(bodyOf(await withKey(String(foreign.apiKey)).expect(200))).toEqual({ active: false });
      // el mismo resource server verifica bien a un cliente de su tenant
      const own = await newClient();
      expect(bodyOf(await withKey(String(own.apiKey)).expect(200))).toMatchObject({ active: true });
    });
  });

  describe("autenticación del resource server y pedido", () => {
    it("sin credencial 401; sin el scope credentials:verify 403; con credentials:read solo, 403", async () => {
      const c = await newClient();
      await call(
        t,
        "post",
        "/v1/credentials/verify",
        { headers: {} },
        JSON.stringify({ type: "api_key", credential: String(c.apiKey) }),
      ).expect(401);
      const readOnly = await createClient(w, {
        allowedAuthModes: ["basic"],
        scopes: ["credentials:read"],
      });
      await verify(
        { type: "api_key", credential: String(c.apiKey) },
        { Authorization: basicAuth(readOnly.clientId, String(readOnly.secret)) },
      ).expect(403);
      await verify(
        { type: "api_key", credential: String(c.apiKey) },
        { Authorization: basicAuth(rs.clientId, `gcs1_${"A".repeat(43)}`) },
      ).expect(401);
    });

    it("pedido mal formado: 400 sin eco de la credencial", async () => {
      const secret = `gdn_live_${"Z".repeat(30)}`;
      const bad: unknown[] = [
        {},
        { type: "bearer", credential: secret },
        { type: "api_key", credential: secret, extra: 1 },
        { type: "api_key", credential: 7 },
        { type: "api_key", credential: "" },
        { type: "api_key", credential: secret, client_ip: "no-es-ip" },
        { type: "grs1", kid: "k", scheme: "GRS1-HMAC-SHA256", canonical: "x", signature: "AAAA" },
        { type: "grs1", kid: "k 1", scheme: "GRS1-HMAC-SHA256", canonical: "x", signature: "AAAA" },
        [],
        "texto",
      ];
      for (const body of bad) {
        const res = await verify(body).expect(400);
        expect(JSON.stringify(res.body)).not.toContain(secret);
      }
    });

    it("la credencial presentada no queda en la auditoría", async () => {
      const c = await newClient();
      const secret = String(c.apiKey);
      await withKey(`${secret.slice(0, -6)}BBBBBB`).expect(200);
      await verify({ type: "api_key", credential: `${secret}\n` }).expect(400);
      expect(JSON.stringify(t.prisma.auditEvent)).not.toContain(secret.slice(0, -6));
      expect(JSON.stringify(t.prisma.auditEvent)).not.toContain(String(c.secret));
    });
  });

  describe("rate limit", () => {
    it("el presupuesto de rechazos del RS se agota con 429 y las válidas siguen pasando", async () => {
      const limited = await createClient(w, {
        allowedAuthModes: ["basic"],
        scopes: ["credentials:verify"],
        rateLimitPerMinute: 10,
        burst: 0,
      });
      const headers = { Authorization: basicAuth(limited.clientId, String(limited.secret)) };
      const target = await newClient();
      const fake = `${String(target.apiKey).slice(0, -6)}CCCCCC`;
      for (let i = 0; i < 5; i += 1) {
        expect(
          bodyOf(await verify({ type: "api_key", credential: fake }, headers).expect(200)),
        ).toEqual({ active: false });
      }
      const over = await verify({ type: "api_key", credential: fake }, headers).expect(429);
      expect(Number(over.headers["retry-after"])).toBeGreaterThan(0);
      expect(
        bodyOf(
          await verify({ type: "api_key", credential: String(target.apiKey) }, headers).expect(200),
        ),
      ).toMatchObject({ active: true });
    });

    it("el rate limit del cliente verificado devuelve 429 con la credencial ya comprobada", async () => {
      const slow = await newClient({ rateLimitPerMinute: 2, burst: 0 });
      await withKey(String(slow.apiKey)).expect(200);
      await withKey(String(slow.apiKey)).expect(200); // en caché, pero cuenta para el límite
      const over = await withKey(String(slow.apiKey)).expect(429);
      expect(Number(over.headers["retry-after"])).toBeGreaterThan(0);
      t.clock.advanceSeconds(61);
      await w.refresh();
      await withKey(String(slow.apiKey)).expect(200);
    });
  });
});
