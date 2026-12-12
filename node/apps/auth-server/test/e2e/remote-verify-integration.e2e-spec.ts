// Integración de punta a punta (sin docker ni base real): el auth-server corre en proceso (con los
// mismos overrides de los demás e2e) y un resource server Express de `guardian-express` verifica una
// API key GAK-1, un Basic `gcs1_` y una request GRS-1 contra `POST /v1/credentials/verify` por HTTP
// real, con caché y con invalidación por el feed SSE de revocaciones.
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import express from "express";
import request from "supertest";
import {
  RemoteCredentialClient,
  RevocationFeed,
  createGuardian,
  currentPrincipal,
  grsRawBodyMiddleware,
  rawBodySaver,
  remoteApiKeyCredential,
  remoteBasicCredential,
  remoteGrsCredential,
} from "@josepanz/guardian-express";
import { signRequest } from "@josepanz/guardian-core";
import {
  basicAuth,
  createClient,
  hmacKeyOf,
  seedApiWorld,
  type ApiWorld,
  type CreatedClient,
} from "../support/api-client-fixtures";
import { createTestApp, type TestApp } from "../support/app";

describe("resource server Express contra credentials/verify (e2e, auth-server en proceso)", () => {
  let t: TestApp;
  let w: ApiWorld;
  let base: string;
  let verifyCalls = 0;
  let rsServer: Server | undefined;
  let feed: RevocationFeed | undefined;
  let rs: ReturnType<typeof express>;

  beforeAll(async () => {
    t = await createTestApp({ THROTTLE_LIMIT: "100000" });
    w = await seedApiWorld(t);
    await t.app.listen(0, "127.0.0.1");
    base = `http://127.0.0.1:${String((t.app.getHttpServer().address() as AddressInfo).port)}`;

    // El cliente del resource server: scope de verificación y de lectura del feed.
    const validator = await createClient(w, {
      name: "resource-server",
      allowedAuthModes: ["basic"],
      scopes: ["credentials:verify", "credentials:read"],
    });
    const validatorAuth = {
      Authorization: basicAuth(validator.clientId, String(validator.secret)),
    };
    // Cuenta las llamadas reales al auth-server (para probar la caché del resource server).
    const counting = (url: string, init?: RequestInit): Promise<Response> => {
      if (url.endsWith("/v1/credentials/verify")) verifyCalls += 1;
      return fetch(url, init);
    };
    const http = { fetch: counting, allowInsecureHttp: true };
    const client = new RemoteCredentialClient({
      verifyUrl: `${base}/v1/credentials/verify`,
      validatorAuth,
      ...http,
    });
    feed = new RevocationFeed({
      feedUrl: `${base}/v1/credentials/revocations`,
      streamUrl: `${base}/v1/credentials/revocations/stream`,
      validatorAuth,
      targets: [client],
      ...http,
    });
    feed.start();

    const guardian = createGuardian({
      credentials: [
        remoteApiKeyCredential(client),
        remoteBasicCredential(client),
        remoteGrsCredential(client),
      ],
    });
    rs = express();
    rs.use(grsRawBodyMiddleware({ limitBytes: 1_048_576 }));
    rs.use(express.json({ verify: rawBodySaver })); // cuerpo crudo exacto para el hash de GRS-1
    rs.get("/reports", guardian.requireScopes("reports:read"), (req, res) => {
      const p = currentPrincipal(req);
      res.json({ subject: p.subject, type: p.credentialType, tenant: p.tenant });
    });
    rs.post("/reports", guardian.requireScopes("reports:write"), (req, res) => {
      res.json({ ok: currentPrincipal(req).credentialType });
    });
    // Espera a que el stream SSE esté conectado (el push es lo que se prueba).
    for (let i = 0; i < 200 && !feed.streaming; i += 1) await new Promise((r) => setTimeout(r, 10));
    expect(feed.streaming).toBe(true);
  });

  afterAll(async () => {
    feed?.stop();
    await feed?.stopped();
    rsServer?.close();
    await t.app.close();
  });
  beforeEach(async () => {
    await w.refresh();
    verifyCalls = 0;
  });

  const newClient = (body: Record<string, unknown> = {}): Promise<CreatedClient> =>
    createClient(w, {
      allowedAuthModes: ["api_key", "basic", "signed"],
      scopes: ["reports:read"],
      ...body,
    });

  it("API key válida: 200 con la identidad; la segunda request sale de la caché del RS", async () => {
    const c = await newClient();
    const res = await request(rs).get("/reports").set("x-api-key", String(c.apiKey)).expect(200);
    expect(res.body).toEqual({
      subject: c.clientId,
      type: "api_key",
      tenant: w.adminTenant.tenant.publicId,
    });
    await request(rs).get("/reports").set("x-api-key", String(c.apiKey)).expect(200);
    expect(verifyCalls).toBe(1);
  });

  it("Basic válido: 200; secreto equivocado, key falsa y sin credencial: 401 genérico", async () => {
    const c = await newClient();
    const ok = await request(rs)
      .get("/reports")
      .set("Authorization", basicAuth(c.clientId, String(c.secret)))
      .expect(200);
    expect(ok.body).toMatchObject({ type: "basic", subject: c.clientId });
    const bad = [
      request(rs)
        .get("/reports")
        .set("Authorization", basicAuth(c.clientId, `gcs1_${"A".repeat(43)}`)),
      request(rs)
        .get("/reports")
        .set("Authorization", basicAuth("no-existe", `gcs1_${"A".repeat(43)}`)),
      request(rs)
        .get("/reports")
        .set("x-api-key", `${String(c.apiKey).slice(0, -6)}AAAAAA`),
      request(rs).get("/reports"),
    ];
    for (const r of bad) {
      const res = await r.expect(401);
      expect(res.body).toEqual({ error: "unauthorized" });
    }
  });

  it("scope insuficiente: 403 aunque la credencial sea válida", async () => {
    const c = await newClient();
    await request(rs).post("/reports").set("x-api-key", String(c.apiKey)).send({}).expect(403);
  });

  it("GRS-1: el RS manda canonical, kid y firma; el replay se rechaza en el auth-server", async () => {
    const c = await newClient({ scopes: ["reports:write"] });
    const body = Buffer.from('{"a":1}');
    const signed = signRequest({
      kid: String(c.kid),
      key: hmacKeyOf(String(c.apiKey)),
      request: {
        method: "POST",
        target: "/reports",
        headers: [
          ["host", "api.example.com"],
          ["content-type", "application/json"],
        ],
        body,
      },
      signedHeaders: ["host", "content-type"],
      ts: t.clock.nowSeconds(),
    });
    const send = () =>
      request(rs)
        .post("/reports")
        .set("Host", "api.example.com")
        .set("Content-Type", "application/json")
        .set("Authorization", signed.authorization)
        .send(body.toString());
    const ok = await send().expect(200);
    expect(ok.body).toEqual({ ok: "grs1" });
    await send().expect(401); // mismo nonce
    expect(verifyCalls).toBe(2); // GRS-1 nunca se cachea
    // cuerpo alterado: la firma no corresponde
    await request(rs)
      .post("/reports")
      .set("Host", "api.example.com")
      .set("Content-Type", "application/json")
      .set("Authorization", signed.authorization)
      .send('{"a":2}')
      .expect(401);
  });

  it("una key revocada deja de valer en el RS apenas llega el evento SSE (sin esperar el TTL)", async () => {
    const c = await newClient();
    await request(rs).get("/reports").set("x-api-key", String(c.apiKey)).expect(200);
    await request(rs).get("/reports").set("x-api-key", String(c.apiKey)).expect(200);
    expect(verifyCalls).toBe(1); // cacheada en el RS
    const seq = feed?.position ?? 0;
    await w.admin
      .post(`${w.base}/api-clients/${c.id}/credentials/${String(c.kid)}/revoke`, {
        reason: "filtrada",
      })
      .expect(204);
    for (let i = 0; i < 200 && (feed?.position ?? 0) === seq; i += 1) {
      await new Promise((r) => setTimeout(r, 10));
    }
    expect(feed?.position).toBeGreaterThan(seq);
    await request(rs).get("/reports").set("x-api-key", String(c.apiKey)).expect(401);
    expect(verifyCalls).toBe(2); // la caché se invalidó: volvió a preguntar y el servidor dijo no
  });

  it("auth-server inaccesible: el RS falla cerrado (503) y no sirve nada de caché vencida", async () => {
    const dead = new RemoteCredentialClient({
      verifyUrl: "http://127.0.0.1:1/v1/credentials/verify",
      validatorAuth: {},
      allowInsecureHttp: true,
      timeoutMs: 500,
    });
    const app = express();
    app.get(
      "/x",
      createGuardian({ credentials: [remoteApiKeyCredential(dead)] }).authenticated(),
      (_q, r) => r.json({}),
    );
    const c = await newClient();
    await request(app).get("/x").set("x-api-key", String(c.apiKey)).expect(503);
  });
});
