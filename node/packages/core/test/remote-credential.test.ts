// Credenciales remotas (modo por defecto): API key, Basic y GRS-1 contra un `credentials/verify`
// simulado con `fetch` inyectado. Cubre el contrato (CREDENTIAL-VERIFY §3-§6): pedido, caché con
// TTL e invalidación, GRS-1 sin caché, fallo cerrado y que la credencial no se filtra en errores.
import { describe, expect, it } from "vitest";
import {
  GuardianPipeline,
  RemoteCredentialClient,
  generateApiKey,
  KeyRing,
  remoteApiKeyCredential,
  remoteBasicCredential,
  remoteGrsCredential,
  signRequest,
  type FetchLike,
  type GuardianRequest,
  type VerifyCredentialResult,
} from "../src/index.js";

const NOW = 1_700_000_000;
const ring = KeyRing.fromRootHex("11".repeat(32), { 1: "active" });
const GOOD: VerifyCredentialResult = {
  active: true,
  type: "api_key",
  client_id: "svc-reports",
  sub: "svc-reports",
  tenant: "acme",
  scopes: ["reports:read"],
  status: "active",
  kid: "kid-1",
  exp: null,
  cache_ttl: 60,
};

interface Call {
  readonly url: string;
  readonly headers: Record<string, string>;
  readonly body: Record<string, unknown>;
}

function server(respond: (c: Call) => { status: number; body?: unknown }) {
  const calls: Call[] = [];
  const fetch: FetchLike = (url, init) => {
    const c: Call = {
      url,
      headers: init?.headers as Record<string, string>,
      body: JSON.parse(init?.body as string) as Record<string, unknown>,
    };
    calls.push(c);
    const r = respond(c);
    return Promise.resolve(new Response(JSON.stringify(r.body ?? {}), { status: r.status }));
  };
  return { calls, fetch };
}

const make = (
  respond: Parameters<typeof server>[0],
  extra: { cacheTtlSeconds?: number; now?: () => number } = {},
) => {
  const s = server(respond);
  const client = new RemoteCredentialClient({
    verifyUrl: "https://auth.example.com/v1/credentials/verify",
    validatorAuth: { authorization: "Bearer rs-token" },
    fetch: s.fetch,
    now: () => NOW,
    ...extra,
  });
  return { ...s, client };
};

const req = (
  headers: Record<string, string>,
  extra: Partial<GuardianRequest> = {},
): GuardianRequest => ({
  method: "GET",
  target: "/v1/items",
  headers,
  body: new Uint8Array(0),
  ...extra,
});

const key = generateApiKey(ring, {
  version: 1,
  prefix: "gdn",
  env: "live",
  tenant: "acme",
  client: "c-1",
  generation: 1,
}).key;

describe("API key remota", () => {
  it("envía el pedido del contrato, con la credencial del RS y la IP del cliente", async () => {
    const t = make(() => ({ status: 200, body: GOOD }));
    const p = new GuardianPipeline({
      credentials: [remoteApiKeyCredential(t.client)],
      now: () => NOW,
    });
    const principal = await p.authenticate(req({ "x-api-key": key }, { ip: "203.0.113.7" }));
    expect(principal).toMatchObject({
      kind: "client",
      credentialType: "api_key",
      subject: "svc-reports",
      tenant: "acme",
      scopes: ["reports:read"],
      kid: "kid-1",
    });
    expect(t.calls).toHaveLength(1);
    expect(t.calls[0]?.headers.authorization).toBe("Bearer rs-token");
    expect(t.calls[0]?.body).toEqual({
      type: "api_key",
      credential: key,
      client_ip: "203.0.113.7",
    });
  });

  it("cachea el resultado positivo y no vuelve a llamar; la invalidación por kid lo descarta", async () => {
    const t = make(() => ({ status: 200, body: GOOD }));
    const cred = remoteApiKeyCredential(t.client);
    const p = new GuardianPipeline({ credentials: [cred], now: () => NOW });
    await p.authenticate(req({ "x-api-key": key }));
    await p.authenticate(req({ "x-api-key": key }));
    expect(t.calls).toHaveLength(1);
    cred.invalidate("kid-1");
    await p.authenticate(req({ "x-api-key": key }));
    expect(t.calls).toHaveLength(2);
    t.client.invalidate("svc-reports"); // por client_id
    await p.authenticate(req({ "x-api-key": key }));
    expect(t.calls).toHaveLength(3);
  });

  it("acota la caché a cache_ttl y al exp, y no cachea con cache_ttl 0", async () => {
    let clock = NOW;
    const t = make(() => ({ status: 200, body: { ...GOOD, cache_ttl: 10 } }), { now: () => clock });
    const p = new GuardianPipeline({
      credentials: [remoteApiKeyCredential(t.client)],
      now: () => clock,
    });
    await p.authenticate(req({ "x-api-key": key }));
    clock += 9;
    await p.authenticate(req({ "x-api-key": key }));
    expect(t.calls).toHaveLength(1);
    clock += 1; // 10 s: vencida, sin stale-if-error
    await p.authenticate(req({ "x-api-key": key }));
    expect(t.calls).toHaveLength(2);

    const zero = make(() => ({ status: 200, body: { ...GOOD, cache_ttl: 0 } }));
    const p0 = new GuardianPipeline({
      credentials: [remoteApiKeyCredential(zero.client)],
      now: () => NOW,
    });
    await p0.authenticate(req({ "x-api-key": key }));
    await p0.authenticate(req({ "x-api-key": key }));
    expect(zero.calls).toHaveLength(2);

    clock = NOW;
    const exp = make(() => ({ status: 200, body: { ...GOOD, exp: NOW + 5 } }), {
      now: () => clock,
    });
    const pe = new GuardianPipeline({
      credentials: [remoteApiKeyCredential(exp.client)],
      now: () => clock,
    });
    await pe.authenticate(req({ "x-api-key": key }));
    clock = NOW + 4;
    await pe.authenticate(req({ "x-api-key": key }));
    expect(exp.calls).toHaveLength(1);
    clock = NOW + 5; // exp == now: nunca se sirve de caché
    await pe.authenticate(req({ "x-api-key": key }));
    expect(exp.calls).toHaveLength(2);
  });

  it("un TTL configurado mayor que 60 s se rechaza", () => {
    expect(
      () =>
        new RemoteCredentialClient({
          verifyUrl: "https://auth.example.com/v",
          validatorAuth: {},
          cacheTtlSeconds: 61,
        }),
    ).toThrow("INVALID_CACHE_PARAMS");
  });

  it("active:false es 401, y no se cachea el rechazo", async () => {
    const t = make(() => ({ status: 200, body: { active: false } }));
    const p = new GuardianPipeline({
      credentials: [remoteApiKeyCredential(t.client)],
      now: () => NOW,
    });
    await expect(p.authenticate(req({ "x-api-key": key }))).rejects.toMatchObject({ status: 401 });
    await expect(p.authenticate(req({ "x-api-key": key }))).rejects.toMatchObject({ status: 401 });
    expect(t.calls).toHaveLength(2);
  });

  it("falla cerrado: 5xx, 401/403/429 del RS, respuesta rara o tipo distinto no aceptan", async () => {
    const cases: [number, unknown, number][] = [
      [500, {}, 503],
      [503, {}, 503],
      [401, {}, 503],
      [403, {}, 503],
      [429, {}, 503],
      [200, { active: "true" }, 503],
      [
        200,
        {
          active: true,
          type: "basic",
          client_id: "x",
          tenant: "t",
          scopes: [],
          exp: null,
          cache_ttl: 1,
        },
        503,
      ],
      [200, { ...GOOD, scopes: "reports:read" }, 503],
      [200, { ...GOOD, cache_ttl: 1.5 }, 503],
      [200, "nada", 503],
      [400, {}, 401],
    ];
    for (const [status, body, expected] of cases) {
      const t = make(() => ({ status, body }));
      const p = new GuardianPipeline({
        credentials: [remoteApiKeyCredential(t.client)],
        now: () => NOW,
      });
      await expect(p.authenticate(req({ "x-api-key": key }))).rejects.toMatchObject({
        status: expected,
      });
    }
  });

  it("red caída es 503 y la credencial nunca aparece en el error", async () => {
    const client = new RemoteCredentialClient({
      verifyUrl: "https://auth.example.com/v1/credentials/verify",
      validatorAuth: {},
      fetch: () => Promise.reject(new Error(`boom ${key}`)),
      now: () => NOW,
    });
    const p = new GuardianPipeline({
      credentials: [remoteApiKeyCredential(client)],
      now: () => NOW,
    });
    const e: unknown = await p.authenticate(req({ "x-api-key": key })).catch((x: unknown) => x);
    expect(e).toMatchObject({ status: 503 });
    expect(JSON.stringify(e)).not.toContain(key);
    expect((e as Error).message).not.toContain(key);
  });

  it("el pre-chequeo local de formato y CRC evita la llamada de red", async () => {
    const t = make(() => ({ status: 200, body: GOOD }));
    const p = new GuardianPipeline({
      credentials: [remoteApiKeyCredential(t.client, { prefix: "gdn" })],
      now: () => NOW,
    });
    await expect(p.authenticate(req({ "x-api-key": "gdn_live_basura" }))).rejects.toMatchObject({
      status: 401,
    });
    await expect(
      p.authenticate(req({ "x-api-key": `${key.slice(0, -1)}${key.endsWith("0") ? "1" : "0"}` })),
    ).rejects.toMatchObject({ status: 401 });
    expect(t.calls).toHaveLength(0);
    await p.authenticate(req({ "x-api-key": key }));
    expect(t.calls).toHaveLength(1);
  });

  it("una credencial de más de 4096 caracteres es 401 sin red", async () => {
    const t = make(() => ({ status: 200, body: GOOD }));
    const p = new GuardianPipeline({
      credentials: [remoteApiKeyCredential(t.client)],
      now: () => NOW,
    });
    await expect(p.authenticate(req({ "x-api-key": "a".repeat(4097) }))).rejects.toMatchObject({
      status: 401,
    });
    expect(t.calls).toHaveLength(0);
  });

  it("una IP que no es literal se omite del pedido", async () => {
    const t = make(() => ({ status: 200, body: GOOD }));
    const p = new GuardianPipeline({
      credentials: [remoteApiKeyCredential(t.client)],
      now: () => NOW,
    });
    await p.authenticate(req({ "x-api-key": key }, { ip: "no-es-ip" }));
    expect(t.calls[0]?.body).toEqual({ type: "api_key", credential: key });
  });

  it("exige https salvo allowInsecureHttp", () => {
    expect(
      () =>
        new RemoteCredentialClient({ verifyUrl: "http://auth.example.com/v", validatorAuth: {} }),
    ).toThrow("INSECURE_URL");
    expect(
      () =>
        new RemoteCredentialClient({
          verifyUrl: "http://localhost:3000/v",
          validatorAuth: {},
          allowInsecureHttp: true,
        }),
    ).not.toThrow();
  });
});

describe("Basic remoto", () => {
  const token = Buffer.from("svc-reports:gcs1_algo").toString("base64");
  it("envía el valor tras 'Basic ' sin decodificar y cachea", async () => {
    const t = make(() => ({ status: 200, body: { ...GOOD, type: "basic", kid: undefined } }));
    const cred = remoteBasicCredential(t.client);
    const p = new GuardianPipeline({ credentials: [cred], now: () => NOW });
    const principal = await p.authenticate(req({ authorization: `Basic ${token}` }));
    expect(principal).toMatchObject({ credentialType: "basic", clientId: "svc-reports" });
    expect(t.calls[0]?.body).toEqual({ type: "basic", credential: token });
    await p.authenticate(req({ authorization: `Basic ${token}` }));
    expect(t.calls).toHaveLength(1);
    cred.invalidate("svc-reports");
    await p.authenticate(req({ authorization: `Basic ${token}` }));
    expect(t.calls).toHaveLength(2);
  });
});

describe("GRS-1 remoto", () => {
  const body = Buffer.from('{"a":1}');
  const signed = (): {
    authorization: string;
    canonical: string;
    signature: string;
    nonce: string;
  } =>
    signRequest({
      kid: "gk-1",
      key: { alg: "hmac", key: Buffer.alloc(32, 7) },
      request: {
        method: "POST",
        target: "/v1/items?b=2&a=1",
        headers: [
          ["host", "api.example.com"],
          ["content-type", "application/json"],
        ],
        body,
      },
      signedHeaders: ["host", "content-type"],
      ts: NOW,
    });
  const request = (authorization: string): GuardianRequest => ({
    method: "POST",
    target: "/v1/items?b=2&a=1",
    headers: { authorization, host: "api.example.com", "content-type": "application/json" },
    rawHeaders: [
      "host",
      "api.example.com",
      "content-type",
      "application/json",
      "authorization",
      authorization,
    ],
    body,
  });

  it("envía canonical, kid, esquema y firma (nunca el cuerpo) y no cachea", async () => {
    const t = make(() => ({ status: 200, body: { ...GOOD, type: "grs1", cache_ttl: 0 } }));
    const p = new GuardianPipeline({
      credentials: [remoteGrsCredential(t.client)],
      now: () => NOW,
    });
    const s = signed();
    const principal = await p.authenticate(request(s.authorization));
    expect(principal).toMatchObject({ credentialType: "grs1", clientId: "svc-reports" });
    expect(t.calls[0]?.body).toEqual({
      type: "grs1",
      kid: "gk-1",
      scheme: "GRS1-HMAC-SHA256",
      canonical: s.canonical,
      signature: s.signature,
    });
    expect(JSON.stringify(t.calls[0]?.body)).not.toContain('{"a":1}');
    // Aunque el servidor diga cache_ttl alto, GRS-1 jamás se cachea: otra request = otra llamada.
    const t2 = make(() => ({ status: 200, body: { ...GOOD, type: "grs1", cache_ttl: 60 } }));
    const p2 = new GuardianPipeline({
      credentials: [remoteGrsCredential(t2.client)],
      now: () => NOW,
    });
    await p2.authenticate(request(s.authorization));
    await p2.authenticate({ ...request(s.authorization), method: "POST" });
    expect(t2.calls).toHaveLength(2);
  });

  it("sin cuerpo crudo capturado rechaza (503) y una firma mal formada es 401", async () => {
    const t = make(() => ({ status: 200, body: GOOD }));
    const p = new GuardianPipeline({
      credentials: [remoteGrsCredential(t.client)],
      now: () => NOW,
    });
    const full = request(signed().authorization);
    const noBody: GuardianRequest = {
      method: full.method,
      target: full.target,
      headers: full.headers,
      rawHeaders: full.rawHeaders,
    };
    await expect(p.authenticate(noBody)).rejects.toMatchObject({ status: 503 });
    await expect(p.authenticate(request("GRS1-HMAC-SHA256 kid=x"))).rejects.toMatchObject({
      status: 401,
    });
    expect(t.calls).toHaveLength(0);
  });
});
