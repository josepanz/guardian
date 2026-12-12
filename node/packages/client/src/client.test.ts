// Cliente saliente: estrategias, single-flight, refresh antes de vencer, GRS-1 con cuerpo crudo de
// cualquier content-type y reintentos solo para métodos idempotentes. `fetch` es un doble local.
import { describe, expect, it } from "vitest";
import { parseAuthorization, verifyRequestSignature } from "@josepanz/guardian-core";
import {
  apiKey,
  basic,
  bearer,
  clientCredentials,
  composite,
  createClient,
  grs1,
  none,
  type FetchFn,
} from "./index.js";

const NOW = 1_800_000_000;
const key = Buffer.alloc(32, 3);

interface Seen {
  url: string;
  method: string;
  headers: Headers;
  body: Uint8Array;
}

/** `fetch` doble: responde según `plan` (función o respuestas en orden) y registra lo recibido. */
function fake(plan: (n: number, s: Seen) => Response | Error): { fetch: FetchFn; seen: Seen[] } {
  const seen: Seen[] = [];
  const fetch: FetchFn = async (url, init) => {
    const s: Seen = {
      url,
      method: init?.method ?? "GET",
      headers: new Headers(init?.headers),
      body:
        init?.body === undefined || init.body === null
          ? new Uint8Array(0)
          : new Uint8Array(await new Response(init.body).arrayBuffer()),
    };
    seen.push(s);
    const out = plan(seen.length, s);
    if (out instanceof Error) throw out;
    return out;
  };
  return { fetch, seen };
}
const ok = (body = "ok", status = 200, headers: Record<string, string> = {}): Response =>
  new Response(body, { status, headers });
const noSleep = { sleep: () => Promise.resolve(), random: () => 0 };
const base = "https://api.example.com";

describe("estrategias simples", () => {
  it("none, basic, apiKey y bearer (fijo o proveedor)", async () => {
    const f = fake(() => ok());
    const get = (auth: Parameters<typeof createClient>[0]["auth"]): Promise<Response> =>
      createClient({ baseUrl: base, auth, fetch: f.fetch }).request("/v1/x");
    await get(none());
    await get(basic("portal", "gcs1_secreto-falso"));
    await get(apiKey("gdn_live_clave-falsa"));
    await get(apiKey("k", "x-otra"));
    await get(bearer("tok"));
    await get(bearer(() => Promise.resolve("tok2")));
    const [a, b, c, d, e, g] = f.seen;
    expect(a?.headers.has("authorization")).toBe(false);
    expect(b?.headers.get("authorization")).toBe(
      `Basic ${Buffer.from("portal:gcs1_secreto-falso").toString("base64")}`,
    );
    expect(c?.headers.get("x-api-key")).toBe("gdn_live_clave-falsa");
    expect(d?.headers.get("x-otra")).toBe("k");
    expect(e?.headers.get("authorization")).toBe("Bearer tok");
    expect(g?.headers.get("authorization")).toBe("Bearer tok2");
  });

  it("valida la configuración", async () => {
    expect(() => basic("a:b", "s")).toThrow("INVALID_BASIC");
    expect(() => basic("a", "")).toThrow("INVALID_BASIC");
    expect(() => apiKey("")).toThrow("INVALID_API_KEY");
    const empty = createClient({ baseUrl: base, auth: bearer(""), fetch: fake(() => ok()).fetch });
    await expect(empty.request("/x")).rejects.toThrow("EMPTY_TOKEN");
    expect(() => createClient({ baseUrl: "http://api.example.com", auth: none() })).toThrow(
      "INSECURE_BASE_URL",
    );
    expect(() =>
      createClient({ baseUrl: "http://127.0.0.1:1", auth: none(), allowInsecureHttp: true }),
    ).not.toThrow();
  });

  it("una ruta no puede cambiar el host (anti-SSRF)", async () => {
    const c = createClient({ baseUrl: base, auth: none(), fetch: fake(() => ok()).fetch });
    await expect(c.request("//otro.example.net/x")).rejects.toThrow("CROSS_ORIGIN_PATH");
  });
});

describe("clientCredentials", () => {
  const tokenResponse = (n: number, expiresIn = 300): Response =>
    new Response(
      JSON.stringify({
        access_token: `t${String(n)}`,
        token_type: "Bearer",
        expires_in: expiresIn,
      }),
      {
        status: 200,
        headers: { "content-type": "application/json" },
      },
    );

  it("single-flight: llamadas concurrentes comparten una sola petición de token", async () => {
    const tokens = fake((n) => tokenResponse(n));
    const auth = clientCredentials({
      tokenUrl: `${base}/oauth2/token`,
      clientId: "svc",
      clientSecret: "gcs1_falso",
      scope: "orders:read",
      audience: "api://orders",
      fetch: tokens.fetch,
      now: () => NOW,
    });
    const api = fake(() => ok());
    const client = createClient({ baseUrl: base, auth, fetch: api.fetch });
    await Promise.all(Array.from({ length: 8 }, () => client.request("/v1/x")));
    expect(tokens.seen).toHaveLength(1);
    expect(api.seen.every((s) => s.headers.get("authorization") === "Bearer t1")).toBe(true);
    const form = new URLSearchParams(new TextDecoder().decode(tokens.seen[0]?.body));
    expect(form.get("grant_type")).toBe("client_credentials");
    expect(form.get("scope")).toBe("orders:read");
    expect(tokens.seen[0]?.headers.get("authorization")).toBe(
      `Basic ${Buffer.from("svc:gcs1_falso").toString("base64")}`,
    );
  });

  it("renueva ANTES de vencer (margen) y reutiliza mientras vale", async () => {
    let clock = NOW;
    const tokens = fake((n) => tokenResponse(n, 100));
    const auth = clientCredentials({
      tokenUrl: `${base}/t`,
      clientId: "svc",
      clientSecret: "s",
      refreshSkewSeconds: 30,
      fetch: tokens.fetch,
      now: () => clock,
    });
    const api = fake(() => ok());
    const client = createClient({ baseUrl: base, auth, fetch: api.fetch });
    await client.request("/a");
    clock = NOW + 69; // todavía dentro de (100 - 30)
    await client.request("/a");
    expect(tokens.seen).toHaveLength(1);
    clock = NOW + 71; // ya pasó el margen: el token todavía no venció, pero se renueva
    await client.request("/a");
    expect(tokens.seen).toHaveLength(2);
    expect(api.seen[2]?.headers.get("authorization")).toBe("Bearer t2");
  });

  it("authMethod post, 401 del token endpoint, respuesta inválida y red caída", async () => {
    const post = fake((n) => tokenResponse(n));
    const a = clientCredentials({
      tokenUrl: `${base}/t`,
      clientId: "svc",
      clientSecret: "s",
      authMethod: "post",
      fetch: post.fetch,
      now: () => NOW,
    });
    await createClient({ baseUrl: base, auth: a, fetch: fake(() => ok()).fetch }).request("/x");
    const form = new URLSearchParams(new TextDecoder().decode(post.seen[0]?.body));
    expect([form.get("client_id"), form.get("client_secret")]).toEqual(["svc", "s"]);
    expect(post.seen[0]?.headers.has("authorization")).toBe(false);

    const mk = (r: Response | Error): ReturnType<typeof createClient> =>
      createClient({
        baseUrl: base,
        auth: clientCredentials({
          tokenUrl: `${base}/t`,
          clientId: "a",
          clientSecret: "b",
          fetch: fake(() => r).fetch,
          now: () => NOW,
        }),
        fetch: fake(() => ok()).fetch,
      });
    await expect(mk(new Response("{}", { status: 401 })).request("/x")).rejects.toThrow(
      "TOKEN_REQUEST_FAILED",
    );
    await expect(
      mk(new Response(JSON.stringify({ access_token: "x", expires_in: 0 }))).request("/x"),
    ).rejects.toThrow("TOKEN_RESPONSE_INVALID");
    await expect(
      mk(
        new Response(JSON.stringify({ access_token: "x", expires_in: 5, token_type: "DPoP" })),
      ).request("/x"),
    ).rejects.toThrow("TOKEN_RESPONSE_INVALID");
    await expect(mk(new Error("net")).request("/x")).rejects.toThrow("TOKEN_ENDPOINT_UNREACHABLE");
    expect(() =>
      clientCredentials({
        tokenUrl: "http://auth.example.com/t",
        clientId: "a",
        clientSecret: "b",
      }),
    ).toThrow("INSECURE_TOKEN_URL");
  });

  it("un 401 de la API invalida el token y reintenta una sola vez", async () => {
    const tokens = fake((n) => tokenResponse(n));
    const auth = clientCredentials({
      tokenUrl: `${base}/t`,
      clientId: "a",
      clientSecret: "b",
      fetch: tokens.fetch,
      now: () => NOW,
    });
    const api = fake((n) => (n === 1 ? ok("", 401) : ok()));
    const res = await createClient({ baseUrl: base, auth, fetch: api.fetch }).request("/x", {
      method: "POST",
      body: "{}",
    });
    expect(res.status).toBe(200);
    expect(tokens.seen).toHaveLength(2);
    expect(api.seen.map((s) => s.headers.get("authorization"))).toEqual(["Bearer t1", "Bearer t2"]);
    const always = fake(() => ok("", 401));
    const again = await createClient({ baseUrl: base, auth, fetch: always.fetch }).request("/x");
    expect(again.status).toBe(401);
    expect(always.seen).toHaveLength(2);
  });
});

describe("grs1 con cuerpo crudo de cualquier content-type", () => {
  const strategy = grs1({ kid: "k1", key: { alg: "hmac", key }, now: () => NOW });
  const verify = (s: Seen): void => {
    const auth = s.headers.get("authorization") ?? "";
    const url = new URL(s.url);
    const names = parseAuthorization(auth).headerNames;
    verifyRequestSignature({
      request: {
        method: s.method,
        target: `${url.pathname}${url.search}`,
        headers: names.map((n) => [n, s.headers.get(n) ?? ""] as const),
        body: s.body,
      },
      authorization: auth,
      keys: () => ({ alg: "hmac", key }),
      now: NOW,
    });
  };

  it("firma JSON, binario, urlencoded y multipart (FormData) con los bytes exactos", async () => {
    const f = fake(() => ok());
    const c = createClient({ baseUrl: base, auth: strategy, fetch: f.fetch });
    const form = new FormData();
    form.set("campo", "valor");
    form.set("archivo", new Blob([new Uint8Array([0, 1, 2, 255])]), "a.bin");
    await c.request("/v1/a?x=1&b=2", {
      method: "POST",
      body: JSON.stringify({ a: 1 }),
      headers: { "content-type": "application/json" },
    });
    await c.request("/v1/b", {
      method: "PUT",
      body: new Uint8Array([9, 8, 7]),
      headers: { "content-type": "application/octet-stream" },
    });
    await c.request("/v1/c", { method: "POST", body: new URLSearchParams({ q: "ñ" }) });
    await c.request("/v1/d", { method: "POST", body: form });
    await c.request("/v1/e");
    expect(f.seen).toHaveLength(5);
    for (const s of f.seen)
      expect(() => {
        verify(s);
      }).not.toThrow();
    expect(f.seen[3]?.headers.get("content-type")).toMatch(/^multipart\/form-data; boundary=/);
    // un cuerpo alterado después de firmar NO verifica
    const original = f.seen[1];
    if (original === undefined) throw new Error("falta la request");
    const tampered = { ...original, body: new Uint8Array([9, 8, 6]) };
    expect(() => {
      verify(tampered);
    }).toThrow();
  });

  it("cada intento firma con un nonce nuevo (el reintento no es un replay)", async () => {
    const f = fake((n) => (n === 1 ? ok("", 503) : ok()));
    const c = createClient({ baseUrl: base, auth: strategy, fetch: f.fetch, retry: noSleep });
    await c.request("/v1/x");
    const nonces = f.seen.map(
      (s) => parseAuthorization(s.headers.get("authorization") ?? "").nonce,
    );
    expect(nonces).toHaveLength(2);
    expect(nonces[0]).not.toBe(nonces[1]);
  });

  it("composite: apiKey + grs1; dos estrategias de authorization chocan", async () => {
    const f = fake(() => ok());
    const both = composite(apiKey("clave-falsa"), strategy);
    await createClient({ baseUrl: base, auth: both, fetch: f.fetch }).request("/x");
    expect(f.seen[0]?.headers.get("x-api-key")).toBe("clave-falsa");
    expect(f.seen[0]?.headers.get("authorization")).toMatch(/^GRS1-HMAC-SHA256 /);
    expect(both.name).toBe("composite(apiKey+grs1)");
    expect(() => composite(bearer("a"), basic("a", "b"))).toThrow("CONFLICTING_AUTH_STRATEGIES");
    both.invalidate?.();
  });
});

describe("reintentos", () => {
  it("GET: reintenta ante 503 y error de red, con backoff creciente", async () => {
    const delays: number[] = [];
    const f = fake((n) => (n === 1 ? new Error("reset") : n === 2 ? ok("", 503) : ok("listo")));
    const c = createClient({
      baseUrl: base,
      auth: none(),
      fetch: f.fetch,
      retry: {
        retries: 3,
        baseDelayMs: 100,
        random: () => 1,
        sleep: (ms) => {
          delays.push(ms);
          return Promise.resolve();
        },
      },
    });
    expect(await (await c.request("/x")).text()).toBe("listo");
    expect(f.seen).toHaveLength(3);
    expect(delays).toEqual([100, 200]);
  });

  it("POST nunca se reintenta (no idempotente), ni siquiera ante 503 o red caída", async () => {
    const f = fake(() => ok("", 503));
    const c = createClient({ baseUrl: base, auth: none(), fetch: f.fetch, retry: noSleep });
    expect((await c.request("/x", { method: "POST", body: "x" })).status).toBe(503);
    expect(f.seen).toHaveLength(1);
    const down = fake(() => new Error("net"));
    await expect(
      createClient({ baseUrl: base, auth: none(), fetch: down.fetch, retry: noSleep }).request(
        "/x",
        { method: "POST" },
      ),
    ).rejects.toThrow("REQUEST_FAILED");
    expect(down.seen).toHaveLength(1);
  });

  it("respeta Retry-After (acotado) y se rinde tras agotar los reintentos", async () => {
    const delays: number[] = [];
    const f = fake(() => ok("", 429, { "retry-after": "2" }));
    const c = createClient({
      baseUrl: base,
      auth: none(),
      fetch: f.fetch,
      retry: {
        retries: 2,
        maxDelayMs: 1500,
        sleep: (ms) => {
          delays.push(ms);
          return Promise.resolve();
        },
      },
    });
    expect((await c.request("/x", { method: "DELETE" })).status).toBe(429);
    expect(f.seen).toHaveLength(3);
    expect(delays).toEqual([1500, 1500]);
    // una respuesta 4xx distinta (p. ej. 404) no se reintenta
    const nf = fake(() => ok("", 404));
    await createClient({ baseUrl: base, auth: none(), fetch: nf.fetch, retry: noSleep }).request(
      "/x",
    );
    expect(nf.seen).toHaveLength(1);
  });

  it("sin reintentos configurados usa los valores por defecto", async () => {
    const f = fake(() => ok("", 502));
    const c = createClient({
      baseUrl: base,
      auth: none(),
      fetch: f.fetch,
      retry: { sleep: () => Promise.resolve() },
    });
    await c.request("/x");
    expect(f.seen).toHaveLength(3);
  });
});
