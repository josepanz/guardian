// BFF neutro (`BffSession`): sesión, CSRF, refresh con rotación de cookies, logout, Origin y fallo
// cerrado, contra un auth-server simulado con `fetch` inyectado.
import { describe, expect, it } from "vitest";
import {
  BffSession,
  KeyRing,
  b64uEncode,
  serializeCookie,
  type BffRequest,
  type FetchLike,
} from "../src/index.js";

const ring = KeyRing.fromRootHex("33".repeat(32), { 1: "active" });
const ORIGIN = "https://app.example.com";
const jwt = (payload: Record<string, unknown>): string =>
  `${b64uEncode(Buffer.from('{"alg":"ES256"}'))}.${b64uEncode(Buffer.from(JSON.stringify(payload)))}.sig`;
const ACCESS = jwt({ sub: "u1", sid: "sess-1", permissions: ["orders:read", 7] });

const form = (c: Call | undefined): string => (typeof c?.init.body === "string" ? c.init.body : "");

interface Call {
  readonly url: string;
  readonly init: RequestInit;
}

function make(handler: (c: Call) => { status: number; body?: unknown } | Error) {
  const calls: Call[] = [];
  const fetch: FetchLike = (url, init) => {
    const c = { url, init: init ?? {} };
    calls.push(c);
    const r = handler(c);
    if (r instanceof Error) return Promise.reject(r);
    return Promise.resolve(new Response(JSON.stringify(r.body ?? {}), { status: r.status }));
  };
  const bff = new BffSession({
    authServerUrl: "https://auth.example.com/",
    clientAuth: { authorization: "Basic YmZmOnNlY3JldA==" },
    allowedOrigins: [ORIGIN],
    csrf: { ring, version: 1 },
    fetch,
  });
  return { bff, calls };
}

const req = (
  method: string,
  headers: Record<string, string> = {},
  cookies: Record<string, string> = {},
): BffRequest => ({
  method,
  headers: {
    ...headers,
    ...(Object.keys(cookies).length === 0
      ? {}
      : {
          cookie: Object.entries(cookies)
            .map(([k, v]) => `${k}=${v}`)
            .join("; "),
        }),
  },
});
const at = { "__Host-gdn_at": ACCESS };
const both = { ...at, "__Secure-gdn_rt": "refresh-1" };
const userinfo = (c: Call): { status: number; body?: unknown } =>
  c.url.endsWith("/userinfo") ? { status: 200, body: { sub: "u1", name: "Ana" } } : { status: 404 };

describe("GET /v1/session", () => {
  it("devuelve subject, claims de userinfo y los permisos del access token", async () => {
    const { bff, calls } = make(userinfo);
    const r = await bff.handle(req("GET", {}, at), "");
    expect(r.status).toBe(200);
    expect(r.body).toMatchObject({
      subject: "u1",
      sub: "u1",
      name: "Ana",
      permissions: ["orders:read"],
    });
    expect(calls[0]?.url).toBe("https://auth.example.com/userinfo");
    expect((calls[0]?.init.headers as Record<string, string>).authorization).toBe(
      `Bearer ${ACCESS}`,
    );
    expect(JSON.stringify(r)).not.toContain(ACCESS);
  });
  it("401 sin cookie y cuando userinfo rechaza; 503 si el auth-server cae", async () => {
    expect((await make(userinfo).bff.handle(req("GET"), "/")).status).toBe(401);
    const rejected = make(() => ({ status: 401 }));
    expect((await rejected.bff.handle(req("GET", {}, at), "/")).status).toBe(401);
    const down = make(() => new Error("red"));
    const r = await down.bff.handle(req("GET", {}, at), "/");
    expect(r.status).toBe(503);
    expect(r.setCookie).toEqual([]);
    const err = make(() => ({ status: 500 }));
    expect((await err.bff.handle(req("GET", {}, at), "/")).status).toBe(503);
  });
});

describe("GET /v1/session/csrf", () => {
  it("emite un token ligado al sid y exige sesión válida", async () => {
    const { bff } = make(userinfo);
    const r = await bff.handle(req("GET", {}, at), "/csrf");
    expect(r.status).toBe(200);
    expect(typeof r.body?.csrfToken).toBe("string");
    expect((await bff.handle(req("GET"), "/csrf")).status).toBe(401);
    const noSid = jwt({ sub: "u1" });
    expect((await bff.handle(req("GET", {}, { "__Host-gdn_at": noSid }), "/csrf")).status).toBe(
      401,
    );
  });
});

describe("POST /v1/session/refresh", () => {
  const tokenEndpoint = (c: Call): { status: number; body?: unknown } =>
    c.url.endsWith("/oauth2/token")
      ? { status: 200, body: { access_token: "AT2", expires_in: 600, refresh_token: "RT2" } }
      : { status: 404 };

  it("hace el grant refresh_token con la credencial del BFF y rota las dos cookies", async () => {
    const { bff, calls } = make(tokenEndpoint);
    const r = await bff.handle(req("POST", { origin: ORIGIN }, both), "/refresh");
    expect(r.status).toBe(204);
    const sent = calls[0];
    expect(new URLSearchParams(form(sent)).get("grant_type")).toBe("refresh_token");
    expect(new URLSearchParams(form(sent)).get("refresh_token")).toBe("refresh-1");
    expect((sent?.init.headers as Record<string, string>).authorization).toBe(
      "Basic YmZmOnNlY3JldA==",
    );
    expect(r.setCookie[0]).toBe(
      "__Host-gdn_at=AT2; Path=/; Max-Age=600; Secure; HttpOnly; SameSite=Strict",
    );
    expect(r.setCookie[1]).toBe(
      "__Secure-gdn_rt=RT2; Path=/v1/session; Max-Age=2592000; Secure; HttpOnly; SameSite=Strict",
    );
  });
  it("sin Origin válido: 403 y no llama al auth-server (CSRF por Origin)", async () => {
    const { bff, calls } = make(tokenEndpoint);
    for (const headers of [{}, { origin: "https://evil.example.com" }, { origin: "null" }]) {
      expect((await bff.handle(req("POST", headers, both), "/refresh")).status).toBe(403);
    }
    expect(
      (await bff.handle(req("POST", { "sec-fetch-site": "same-origin" }, both), "/refresh")).status,
    ).toBe(204);
    expect(calls).toHaveLength(1);
  });
  it("sin cookie de refresh: 401; refresh rechazado (reuso, vencido): 401 y borra las cookies", async () => {
    const ok = make(tokenEndpoint);
    expect((await ok.bff.handle(req("POST", { origin: ORIGIN }, at), "/refresh")).status).toBe(401);
    const rejected = make(() => ({ status: 400, body: { error: "invalid_grant" } }));
    const r = await rejected.bff.handle(req("POST", { origin: ORIGIN }, both), "/refresh");
    expect(r.status).toBe(401);
    expect(r.setCookie).toHaveLength(2);
    expect(r.setCookie.every((c) => c.includes("Max-Age=0"))).toBe(true);
  });
  it("respuesta rara del token endpoint: 401; auth-server caído: 503 sin tocar cookies", async () => {
    const weird = make(() => ({ status: 200, body: { access_token: "x", expires_in: "600" } }));
    expect((await weird.bff.handle(req("POST", { origin: ORIGIN }, both), "/refresh")).status).toBe(
      401,
    );
    const down = make(() => new Error("red"));
    const r = await down.bff.handle(req("POST", { origin: ORIGIN }, both), "/refresh");
    expect(r.status).toBe(503);
    expect(r.setCookie).toEqual([]);
  });
});

describe("POST /v1/session/logout", () => {
  it("exige CSRF con sesión, revoca el refresh y borra las cookies", async () => {
    const { bff, calls } = make((c) =>
      c.url.endsWith("/oauth2/revoke") ? { status: 200 } : userinfo(c),
    );
    const csrf = String((await bff.handle(req("GET", {}, at), "/csrf")).body?.csrfToken);
    calls.length = 0;
    const denied = await bff.handle(req("POST", { origin: ORIGIN }, both), "/logout");
    expect(denied.status).toBe(403);
    const wrong = await bff.handle(
      req("POST", { origin: ORIGIN, "x-csrf-token": "x.y" }, both),
      "/logout",
    );
    expect(wrong.status).toBe(403);
    expect(calls).toHaveLength(0);
    const ok = await bff.handle(
      req("POST", { origin: ORIGIN, "x-csrf-token": csrf }, both),
      "/logout",
    );
    expect(ok.status).toBe(204);
    expect(ok.setCookie).toHaveLength(2);
    expect(new URLSearchParams(form(calls[0])).get("token")).toBe("refresh-1");
  });
  it("un CSRF de otra sesión se rechaza", async () => {
    const { bff } = make(userinfo);
    const other = jwt({ sub: "u2", sid: "sess-2" });
    const csrf = String(
      (await bff.handle(req("GET", {}, { "__Host-gdn_at": other }), "/csrf")).body?.csrfToken,
    );
    expect(
      (await bff.handle(req("POST", { origin: ORIGIN, "x-csrf-token": csrf }, both), "/logout"))
        .status,
    ).toBe(403);
  });
  it("sin access vencido igual cierra la sesión (solo Origin) y tolera que la revocación falle", async () => {
    const { bff } = make(() => new Error("red"));
    const r = await bff.handle(
      req("POST", { origin: ORIGIN }, { "__Secure-gdn_rt": "r" }),
      "/logout",
    );
    expect(r.status).toBe(204);
    expect(r.setCookie.every((c) => c.includes("Max-Age=0"))).toBe(true);
  });
});

describe("ruteo y opciones", () => {
  it("método o ruta incorrectos son 404 y establish() arma las cookies de un login", () => {
    const { bff } = make(userinfo);
    expect(bff.establish({ accessToken: "A", expiresIn: 60 })).toEqual([
      "__Host-gdn_at=A; Path=/; Max-Age=60; Secure; HttpOnly; SameSite=Strict",
    ]);
    return Promise.all([
      bff.handle(req("POST", { origin: ORIGIN }, both), "/csrf"),
      bff.handle(req("GET", {}, both), "/refresh"),
      bff.handle(req("GET", {}, both), "/nada"),
    ]).then((rs) => {
      expect(rs.map((r) => r.status)).toEqual([404, 404, 404]);
    });
  });
  it("exige https hacia el auth-server", () => {
    expect(
      () =>
        new BffSession({
          authServerUrl: "http://auth.example.com",
          clientAuth: {},
          allowedOrigins: [],
          csrf: { ring, version: 1 },
        }),
    ).toThrow("INSECURE_URL");
  });
});

describe("serializeCookie con path del refresh", () => {
  it("acepta un path acotado solo en refresh y rechaza el resto", () => {
    expect(
      serializeCookie({ kind: "refresh", value: "r", maxAge: 5, path: "/v1/session" }),
    ).toContain("Path=/v1/session;");
    expect(serializeCookie({ kind: "refresh", value: "r", maxAge: 5 })).toContain(
      "Path=/oauth2/token;",
    );
    for (const path of ["v1", "/a;b", "/a b", "/"]) {
      expect(() => serializeCookie({ kind: "refresh", value: "r", maxAge: 5, path })).toThrow();
    }
    expect(() => serializeCookie({ kind: "access", value: "r", maxAge: 5, path: "/x" })).toThrow();
  });
});
