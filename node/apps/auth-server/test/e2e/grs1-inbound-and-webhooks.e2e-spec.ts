// GRS-1 en la entrada (modo `signed`) y en webhooks salientes (e2e, sin base ni Redis).
//   entrada : replay rechazado, ts fuera de skew y store de nonces caído que responde 503 (fallo
//             cerrado); una firma inválida o una IP denegada NO consumen el nonce;
//   salida  : el receptor verifica con el core (firma, skew, replay y store caído), la clave de un
//             endpoint no sirve para otro y la entrega pasa por el gateway saliente con allowlist.
import {
  GuardianError,
  MemoryNonceStore,
  b64uDecode,
  verifyRequest,
  type NonceStore,
} from "@josepanz/guardian-core";
import { NONCE_STORE } from "../../src/modules/api-clients/nonce-store.provider";
import { WebhookSignerService } from "../../src/modules/api-clients/webhook-signer.service";
import { OutboundError, OutboundService } from "../../src/modules/outbound/outbound.service";
import {
  call,
  createClient,
  grsHeaders,
  hmacKeyOf,
  seedApiWorld,
  signedCall,
  type ApiWorld,
  type CreatedClient,
} from "../support/api-client-fixtures";
import { createTestApp, type TestApp } from "../support/app";
import { bodyOf } from "../support/http";

describe("GRS-1 de entrada: anti-replay, skew y fallo cerrado (e2e, sin base)", () => {
  let t: TestApp;
  let w: ApiWorld;
  let c: CreatedClient;
  const target = "/v1/client/whoami";

  beforeAll(async () => {
    t = await createTestApp({ THROTTLE_LIMIT: "100000", TRUSTED_PROXIES: "127.0.0.1" });
    w = await seedApiWorld(t);
    c = await createClient(w, {
      allowedAuthModes: ["signed"],
      scopes: ["a:read"],
      allowedIps: ["203.0.113.0/24"],
    });
  });
  afterAll(async () => {
    await t.app.close();
  });

  const g = (over: Record<string, unknown> = {}) => ({
    kid: String(c.kid),
    key: hmacKeyOf(String(c.apiKey)),
    target,
    ...over,
  });
  const IP = "203.0.113.5";

  it("un request válido pasa y el mismo request repetido (replay) se rechaza", async () => {
    const headers = grsHeaders(t, g());
    const first = await call(t, "get", target, { headers, ip: IP }).expect(200);
    expect(bodyOf(first)).toMatchObject({ mode: "signed" });
    await call(t, "get", target, { headers, ip: IP }).expect(401);
  });

  it("ts dentro de ±300 s pasa (bordes incluidos) y fuera de skew se rechaza", async () => {
    const now = t.clock.nowSeconds();
    for (const [ts, status] of [
      [now - 300, 200],
      [now + 300, 200],
      [now - 301, 401],
      [now + 301, 401],
      [now - 3600, 401],
    ] as const) {
      await signedCall(t, g({ ts }), IP).expect(status);
    }
  });

  it("la skew es configurable (GRS_SKEW_SECONDS)", async () => {
    const strict = await createTestApp({ THROTTLE_LIMIT: "100000", GRS_SKEW_SECONDS: "30" });
    try {
      const sw = await seedApiWorld(strict);
      const sc = await createClient(sw, { allowedAuthModes: ["signed"], scopes: ["a:read"] });
      const base = { kid: String(sc.kid), key: hmacKeyOf(String(sc.apiKey)), target };
      const now = strict.clock.nowSeconds();
      await signedCall(strict, { ...base, ts: now - 30 }).expect(200);
      await signedCall(strict, { ...base, ts: now - 31 }).expect(401);
    } finally {
      await strict.app.close();
    }
  });

  it("store de nonces caído: 503 (fallo cerrado) y el request no queda aceptado", async () => {
    const store = t.app.get<NonceStore>(NONCE_STORE);
    const down = jest.spyOn(store, "consume").mockRejectedValue(new Error("store caído"));
    try {
      const headers = grsHeaders(t, g());
      await call(t, "get", target, { headers, ip: IP }).expect(503);
      // Con el store de vuelta, el MISMO request (nonce no consumido) pasa.
      down.mockRestore();
      await call(t, "get", target, { headers, ip: IP }).expect(200);
    } finally {
      down.mockRestore();
    }
  });

  it("con el store caído, una firma inválida sigue siendo 401 y una IP denegada, 403 (el 503 es solo para firmas válidas)", async () => {
    const store = t.app.get<NonceStore>(NONCE_STORE);
    const down = jest.spyOn(store, "consume").mockRejectedValue(new Error("store caído"));
    try {
      const other = hmacKeyOf(
        String(
          (await createClient(w, { allowedAuthModes: ["signed"], scopes: ["a:read"] })).apiKey,
        ),
      );
      await signedCall(t, g({ key: other }), IP).expect(401);
      await signedCall(t, g(), "198.51.100.9").expect(403);
      expect(down).not.toHaveBeenCalled();
    } finally {
      down.mockRestore();
    }
  });

  it("una firma inválida no consume el nonce: el request legítimo con ese nonce sigue valiendo", async () => {
    const store = t.app.get<NonceStore>(NONCE_STORE);
    const consume = jest.spyOn(store, "consume");
    try {
      const headers = grsHeaders(t, g({ target: `${target}?x=1` }));
      // La query alterada invalida la firma: se rechaza sin tocar el store de nonces.
      await call(t, "get", `${target}?x=2`, { headers, ip: IP }).expect(401);
      expect(consume).not.toHaveBeenCalled();
      // El request legítimo con el MISMO nonce todavía vale.
      await call(t, "get", `${target}?x=1`, { headers, ip: IP }).expect(200);
      expect(consume).toHaveBeenCalledTimes(1);
    } finally {
      consume.mockRestore();
    }
  });

  it("la canonicalización de la query es estable: orden y percent-encoding equivalentes firman igual", async () => {
    const signed = grsHeaders(t, g({ target: `${target}?b=2&a=%C3%B1` }));
    await call(t, "get", `${target}?a=%c3%b1&b=2`, { headers: signed, ip: IP }).expect(200);
  });

  it("sin `host` entre los headers firmados o con un scheme no soportado: 401", async () => {
    const good = grsHeaders(t, g());
    const noHost = good.Authorization?.replace("headers=host;content-type", "headers=content-type");
    await call(t, "get", target, {
      headers: { ...good, Authorization: String(noHost) },
      ip: IP,
    }).expect(401);
    const badScheme = String(good.Authorization).replace("GRS1-HMAC-SHA256", "GRS1-MD5");
    await call(t, "get", target, { headers: { ...good, Authorization: badScheme }, ip: IP }).expect(
      401,
    );
  });
});

describe("GRS-1 en webhooks salientes (sin red)", () => {
  let t: TestApp;
  let signer: WebhookSignerService;
  const tenant = "tn_acme";
  const url = "https://hooks.example.com/in/events?v=1";
  const body = Buffer.from(JSON.stringify({ evento: "alta", id: 7 }), "utf8");

  beforeAll(async () => {
    t = await createTestApp({ THROTTLE_LIMIT: "100000" });
    signer = t.app.get(WebhookSignerService);
  });
  afterAll(async () => {
    await t.app.close();
  });

  const receiver = (endpointId: string, store: NonceStore) => {
    const reg = signer.registrationKey(tenant, endpointId);
    const key = b64uDecode(reg.key);
    return {
      kid: reg.kid,
      verify: (headers: Record<string, string>, over: { body?: Buffer; now?: number } = {}) =>
        verifyRequest({
          request: {
            method: "POST",
            target: "/in/events?v=1",
            headers: [
              ["host", "hooks.example.com"],
              ["content-type", headers["Content-Type"] ?? ""],
            ],
            body: over.body ?? body,
          },
          authorization: String(headers.Authorization),
          keys: (kid) => (kid === reg.kid ? { alg: "hmac", key } : undefined),
          now: over.now ?? t.clock.nowSeconds(),
          store,
        }),
    };
  };
  const code = async (p: Promise<unknown>): Promise<string> => {
    try {
      await p;
      return "OK";
    } catch (e) {
      return e instanceof GuardianError ? e.code : "ERROR";
    }
  };

  it("el receptor verifica la firma con la clave del endpoint y rechaza el replay", async () => {
    const store = new MemoryNonceStore(() => t.clock.nowSeconds());
    const rx = receiver("endpoint-1", store);
    const signed = signer.sign({ tenant, endpointId: "endpoint-1", url }, body);
    expect(signed.kid).toMatch(/^v1\.endpoint-1$/);
    await expect(rx.verify(signed.headers)).resolves.toMatchObject({ kid: signed.kid });
    expect(await code(rx.verify(signed.headers))).toBe("REPLAYED_NONCE");
  });

  it("cuerpo alterado, otro endpoint y ts fuera de skew se rechazan", async () => {
    const store = new MemoryNonceStore(() => t.clock.nowSeconds());
    const rx = receiver("endpoint-1", store);
    const signed = signer.sign({ tenant, endpointId: "endpoint-1", url }, body);
    expect(await code(rx.verify(signed.headers, { body: Buffer.from("{}") }))).toBe(
      "INVALID_SIGNATURE",
    );
    // La clave de otro endpoint no verifica (dominios separados por endpoint).
    const other = receiver("endpoint-2", store);
    const forOther = signer.sign({ tenant, endpointId: "endpoint-1", url }, body);
    expect(await code(other.verify({ ...forOther.headers }))).toBe("UNKNOWN_KID");
    // Con el kid de endpoint-1 pero la clave de endpoint-2: la firma no verifica.
    const crossKey = b64uDecode(signer.registrationKey(tenant, "endpoint-2").key);
    const cross = signer.sign({ tenant, endpointId: "endpoint-1", url }, body);
    await expect(
      verifyRequest({
        request: {
          method: "POST",
          target: "/in/events?v=1",
          headers: [
            ["host", "hooks.example.com"],
            ["content-type", "application/json"],
          ],
          body,
        },
        authorization: String(cross.headers.Authorization),
        keys: () => ({ alg: "hmac", key: crossKey }),
        now: t.clock.nowSeconds(),
        store,
      }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNATURE" });
    const fresh = signer.sign({ tenant, endpointId: "endpoint-1", url }, body);
    expect(await code(rx.verify(fresh.headers, { now: t.clock.nowSeconds() + 301 }))).toBe(
      "TS_OUT_OF_SKEW",
    );
  });

  it("store del receptor caído: STORE_UNAVAILABLE (el receptor responde 503)", async () => {
    const down: NonceStore = { consume: () => Promise.reject(new Error("caído")) };
    const rx = receiver("endpoint-1", down);
    const signed = signer.sign({ tenant, endpointId: "endpoint-1", url }, body);
    expect(await code(rx.verify(signed.headers))).toBe("STORE_UNAVAILABLE");
  });

  it("la entrega firma y pasa por el gateway saliente; un host fuera de la allowlist no sale", async () => {
    const outbound = t.app.get(OutboundService);
    const spy = jest.spyOn(outbound, "request").mockResolvedValue({
      status: 204,
      headers: new Headers(),
      body: new Uint8Array(),
    });
    try {
      await signer.deliver({ tenant, endpointId: "endpoint-1", url }, { evento: "alta", id: 7 });
      expect(spy).toHaveBeenCalledTimes(1);
      const [calledUrl, req] = spy.mock.calls[0] ?? [];
      expect(calledUrl).toBe(url);
      expect(req?.method).toBe("POST");
      expect(req?.headers?.Authorization).toMatch(/^GRS1-HMAC-SHA256 kid=v1\.endpoint-1,/);
      expect(req?.body).toBe(body.toString("utf8"));
    } finally {
      spy.mockRestore();
    }
    // Sin mock: la allowlist de salida está vacía (fallo cerrado).
    await expect(
      signer.deliver({ tenant, endpointId: "endpoint-1", url }, { x: 1 }),
    ).rejects.toBeInstanceOf(OutboundError);
  });

  it("rechaza un endpointId con caracteres que no caben en el kid", () => {
    expect(() => signer.sign({ tenant, endpointId: "a b", url }, body)).toThrow();
    expect(() => signer.registrationKey(tenant, "x".repeat(60))).toThrow();
  });
});
