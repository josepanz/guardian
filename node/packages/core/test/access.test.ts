// Pipeline de acceso: extractor -> verifier -> resolver, políticas (anyOf/allOf), fallo cerrado y
// verificadores remotos contra un servidor HTTP local efímero (se cierra en afterAll).
import { generateKeyPairSync, type KeyObject } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { Readable } from "node:stream";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  ACR_MFA,
  ACR_PHISHING_RESISTANT,
  ACR_SINGLE,
  AuthenticationError,
  AuthorizationError,
  BodyTooLargeError,
  GuardianError,
  GuardianPipeline,
  KeyRing,
  MemoryNonceStore,
  RevocationFeed,
  StepUpRequiredError,
  UnavailableError,
  VerificationCache,
  allOf,
  allPermissionsGranted,
  allResourcePermissionsGranted,
  anyOf,
  anyPermissionGranted,
  apiKeyCredential,
  assertUnbound,
  basicCredential,
  checkStepUp,
  clientSecretHash,
  defineCredential,
  evaluatePolicy,
  generateApiKey,
  generateClientSecret,
  grsCredential,
  grsRawBodyMiddleware,
  rawBodySaver,
  guardianRequestFrom,
  introspectionCredential,
  isValidPermissionKey,
  isValidResourcePermissionKey,
  jwtCredential,
  leaf,
  permissionMatches,
  principalFromClaims,
  readRawBody,
  resourcePermissionMatches,
  satisfiesAcr,
  scopeCovers,
  signAccessToken,
  signRequest,
  toAccessError,
  verifyCaptchaSiteverify,
  type GuardianRequest,
  type PublicJwk,
  type CaptchaResult,
  type CaptchaVerifyInput,
  type CaptchaVerifyOptions,
} from "../src/index.js";
import { bearerExtractor, captchaTokenOf, grs1Extractor } from "../src/access/extractors.js";

const now = Math.floor(Date.now() / 1000);
const clock = (): number => now;
const req = (
  headers: Record<string, string | string[] | undefined> = {},
  extra: Partial<GuardianRequest> = {},
): GuardianRequest => ({ method: "GET", target: "/x", headers, body: new Uint8Array(0), ...extra });

const pair = (): { privateKey: KeyObject; jwk: PublicJwk } => {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  return {
    privateKey,
    jwk: { ...publicKey.export({ format: "jwk" }), kid: "k1", alg: "ES256" } as PublicJwk,
  };
};
const keys = pair();
const ISS = "https://auth.example.com";

const mint = (
  extra: Record<string, unknown> = {},
  over: { audience?: string } = {},
): Promise<string> =>
  signAccessToken({
    privateKey: keys.privateKey,
    kid: "k1",
    issuer: ISS,
    audience: over.audience ?? "api://orders",
    subject: "user-1",
    tenantId: "t1",
    clientId: "web",
    ttlSeconds: 600,
    now,
    extraClaims: extra,
  });

// ------------------------------------------------------------------ servidor local efímero
type Handler = (req: IncomingMessage, res: ServerResponse, body: string) => void;
let server: Server;
let base = "";
let handler: Handler = (_q, res) => res.writeHead(404).end();
const calls: string[] = [];

beforeAll(async () => {
  server = createServer((q, res) => {
    let body = "";
    q.on("data", (c: Buffer) => (body += c.toString()));
    q.on("end", () => {
      calls.push(`${q.method ?? ""} ${q.url ?? ""}`);
      handler(q, res, body);
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  base = `http://127.0.0.1:${String((server.address() as AddressInfo).port)}`;
});
afterAll(async () => {
  server.closeAllConnections();
  await new Promise<void>((r) =>
    server.close(() => {
      r();
    }),
  );
});
const json = (res: ServerResponse, status: number, body: unknown): void => {
  res.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(body));
};
const http = { allowInsecureHttp: true } as const;

describe("permisos y acr", () => {
  it("el comodín cubre su recurso y nada más", () => {
    expect(permissionMatches("users:*", "users:read")).toBe(true);
    expect(permissionMatches("users:*", "roles:read")).toBe(false);
    expect(permissionMatches("users:read", "users:*")).toBe(false);
    expect(permissionMatches("*", "users:read")).toBe(false);
    expect(isValidPermissionKey("a:b")).toBe(true);
    expect(isValidPermissionKey("*:*")).toBe(false);
    expect(allPermissionsGranted(["a:*"], ["a:x", "a:y"])).toBe(true);
    expect(allPermissionsGranted(["a:x"], ["a:x", "b:y"])).toBe(false);
    expect(anyPermissionGranted(["a:x"], ["b:y", "a:x"])).toBe(true);
    expect(scopeCovers(["portal:*"], "portal:read")).toBe(true);
  });

  it("step-up: acr insuficiente, desconocido o autenticación vieja", () => {
    expect(satisfiesAcr(ACR_PHISHING_RESISTANT, ACR_MFA)).toBe(true);
    expect(satisfiesAcr(ACR_SINGLE, ACR_MFA)).toBe(false);
    expect(satisfiesAcr("otro", ACR_MFA)).toBe(false);
    expect(satisfiesAcr(undefined, ACR_MFA)).toBe(false);
    expect(
      checkStepUp({ acr: ACR_MFA, authTime: now - 10 }, { acr: ACR_MFA, maxAge: 60 }, now),
    ).toBe("ok");
    expect(checkStepUp({ acr: ACR_SINGLE }, { acr: ACR_MFA }, now)).toBe("STEP_UP_ACR");
    expect(checkStepUp({ acr: ACR_MFA }, { maxAge: 60 }, now)).toBe("STEP_UP_STALE");
    expect(checkStepUp({ authTime: now - 600 }, { maxAge: 60 }, now)).toBe("STEP_UP_STALE");
  });

  it("el error de step-up arma el desafío RFC 9470", () => {
    const e = new StepUpRequiredError("STEP_UP_ACR", ACR_MFA, 900);
    expect(e.status).toBe(401);
    expect(e.wwwAuthenticate).toContain('error="insufficient_user_authentication"');
    expect(e.wwwAuthenticate).toContain(`acr_values="${ACR_MFA}"`);
    expect(e.wwwAuthenticate).toContain('max_age="900"');
    expect(new StepUpRequiredError("X", undefined, undefined).wwwAuthenticate).not.toContain(
      "acr_values",
    );
  });

  it("toAccessError no filtra el error original", () => {
    expect(toAccessError(new GuardianError("STORE_UNAVAILABLE"))).toBeInstanceOf(UnavailableError);
    expect(toAccessError(new GuardianError("EXPIRED")).status).toBe(401);
    expect(toAccessError(new Error("secreto")).message).toBe("INVALID_CREDENTIAL");
    const a = new AuthorizationError("X");
    expect(toAccessError(a)).toBe(a);
  });
});

describe("pipeline", () => {
  const fake = (
    type: string,
    header: string,
    subject = "s",
  ): ReturnType<typeof defineCredential> => {
    let n = 0;
    return defineCredential({
      extractor: {
        type,
        extract: (r) => (typeof r.headers[header] === "string" ? "v" : undefined),
      },
      verifier: {
        verify: () => {
          n += 1;
          return Promise.resolve({ n, subject });
        },
      },
      resolver: {
        resolve: (v, t) => ({
          kind: "client",
          credentialType: t,
          subject: v.subject,
          scopes: ["orders:read"],
          permissions: [],
          claims: { n: v.n },
        }),
      },
    });
  };

  it("sin handlers falla cerrado al construir", () => {
    expect(() => new GuardianPipeline({ credentials: [] })).toThrow(
      "GUARDIAN_NO_CREDENTIALS_CONFIGURED",
    );
  });

  it("rechaza tipos duplicados", () => {
    expect(() => new GuardianPipeline({ credentials: [fake("a", "h1"), fake("a", "h2")] })).toThrow(
      "CREDENTIAL_TYPE_DUPLICATED",
    );
  });

  it("sin credencial: 401; con dos tipos a la vez: ambiguo", async () => {
    const p = new GuardianPipeline({ credentials: [fake("a", "h1"), fake("b", "h2")], now: clock });
    await expect(p.authenticate(req())).rejects.toMatchObject({
      status: 401,
      message: "NO_CREDENTIAL",
    });
    await expect(p.authenticate(req({ h1: "x", h2: "y" }))).rejects.toMatchObject({
      message: "AMBIGUOUS_CREDENTIALS",
    });
    // `accept` ignora los tipos no aceptados en vez de tratarlos como ambiguos
    await expect(p.authenticate(req({ h1: "x", h2: "y" }), ["a"])).resolves.toMatchObject({
      credentialType: "a",
    });
    expect(p.registry.types()).toEqual(["a", "b"]);
  });

  it("memoiza la verificación por request y tipo (no consume dos veces)", async () => {
    const p = new GuardianPipeline({ credentials: [fake("a", "h1")], now: clock });
    const r = req({ h1: "x" });
    const [one, two] = await Promise.all([p.authenticate(r), p.authenticate(r)]);
    expect(one.claims.n).toBe(1);
    expect(two).toBe(one);
    expect((await p.authenticate(req({ h1: "x" }))).claims.n).toBe(2); // otra request
  });

  it("un verificador que lanza algo raro es un 401 genérico", async () => {
    const boom = defineCredential({
      extractor: { type: "boom", extract: () => "v" },
      verifier: { verify: () => Promise.reject(new Error("detalle interno")) },
      resolver: { resolve: () => principalFromClaims("boom", { sub: "x" }) },
    });
    const p = new GuardianPipeline({ credentials: [boom] });
    await expect(p.authenticate(req())).rejects.toMatchObject({
      status: 401,
      message: "INVALID_CREDENTIAL",
    });
    expect(typeof p.nowSeconds()).toBe("number");
  });
});

describe("políticas", () => {
  const user = defineCredential({
    extractor: bearerExtractor,
    verifier: {
      verify: () => Promise.resolve({ sub: "u", acr: ACR_SINGLE, permissions: ["users:read"] }),
    },
    resolver: { resolve: (c, t) => principalFromClaims(t, c) },
  });
  const machine = defineCredential({
    extractor: {
      type: "api_key",
      extract: (r) => (typeof r.headers["x-api-key"] === "string" ? "k" : undefined),
    },
    verifier: {
      verify: () => Promise.resolve({ sub: "c", client_id: "c", scope: "orders:read" }),
    },
    resolver: { resolve: (c, t) => principalFromClaims(t, c) },
  });
  const pipe = new GuardianPipeline({ credentials: [user, machine], now: clock });
  const bearer = req({ authorization: `Bearer ${"a".repeat(30)}` });
  const apiKey = req({ "x-api-key": "k" });

  it("hoja vacía: deny por defecto", async () => {
    await expect(evaluatePolicy(pipe, bearer, leaf())).rejects.toMatchObject({
      status: 403,
      message: "NO_POLICY_DECLARED",
    });
    await expect(evaluatePolicy(pipe, bearer, allOf())).rejects.toMatchObject({ status: 403 });
    await expect(evaluatePolicy(pipe, bearer, anyOf())).rejects.toMatchObject({ status: 403 });
  });

  it("permisos y scopes (all/any)", async () => {
    await expect(
      evaluatePolicy(pipe, bearer, leaf({ permissions: ["users:read"] })),
    ).resolves.toMatchObject({ subject: "u" });
    await expect(
      evaluatePolicy(pipe, bearer, leaf({ permissions: ["users:write"] })),
    ).rejects.toMatchObject({ message: "PERMISSION_DENIED" });
    await expect(
      evaluatePolicy(pipe, apiKey, leaf({ scopes: ["orders:read", "orders:write"] })),
    ).rejects.toMatchObject({ message: "SCOPE_MISSING" });
    await expect(
      evaluatePolicy(
        pipe,
        apiKey,
        leaf({ scopes: ["orders:read", "orders:write"], scopeMatch: "any" }),
      ),
    ).resolves.toBeDefined();
    await expect(
      evaluatePolicy(pipe, apiKey, leaf({ authenticated: true })),
    ).resolves.toBeDefined();
  });

  it("anyOf: usuario o cliente, y elige el error más informativo", async () => {
    const policy = anyOf(
      leaf({ accept: ["bearer"], permissions: ["users:read"] }),
      leaf({ accept: ["api_key"], scopes: ["orders:read"] }),
    );
    await expect(evaluatePolicy(pipe, bearer, policy)).resolves.toMatchObject({
      credentialType: "bearer",
    });
    await expect(evaluatePolicy(pipe, apiKey, policy)).resolves.toMatchObject({
      credentialType: "api_key",
    });
    await expect(evaluatePolicy(pipe, req(), policy)).rejects.toMatchObject({ status: 401 });
    const denied = anyOf(
      leaf({ accept: ["bearer"], permissions: ["users:write"] }),
      leaf({ accept: ["api_key"], scopes: ["orders:read"] }),
    );
    await expect(evaluatePolicy(pipe, bearer, denied)).rejects.toMatchObject({ status: 403 });
    const stepUp = anyOf(
      leaf({ accept: ["bearer"], acr: ACR_MFA }),
      leaf({ accept: ["bearer"], permissions: ["x:y"] }),
    );
    await expect(evaluatePolicy(pipe, bearer, stepUp)).rejects.toBeInstanceOf(StepUpRequiredError);
  });

  it("allOf exige todas las hojas y devuelve la primera identidad", async () => {
    await expect(
      evaluatePolicy(
        pipe,
        bearer,
        allOf(leaf({ permissions: ["users:read"] }), leaf({ authenticated: true })),
      ),
    ).resolves.toMatchObject({ subject: "u" });
    await expect(
      evaluatePolicy(
        pipe,
        bearer,
        allOf(leaf({ authenticated: true }), leaf({ permissions: ["a:b"] })),
      ),
    ).rejects.toBeInstanceOf(AuthorizationError);
  });

  it("step-up con maxAge sin auth_time", async () => {
    await expect(evaluatePolicy(pipe, bearer, leaf({ maxAge: 60 }))).rejects.toMatchObject({
      message: "STEP_UP_STALE",
    });
  });

  it("un error inesperado no se disfraza", async () => {
    const broken = new GuardianPipeline({
      credentials: [
        defineCredential({
          extractor: bearerExtractor,
          verifier: { verify: () => Promise.resolve({}) },
          resolver: {
            resolve: () => {
              throw new TypeError("bug");
            },
          },
        }),
      ],
    });
    // el resolver que lanza un TypeError llega al llamador como 401 genérico (no se filtra el detalle)
    await expect(
      evaluatePolicy(broken, bearer, anyOf(leaf({ authenticated: true }))),
    ).rejects.toMatchObject({ status: 401, message: "INVALID_CREDENTIAL" });
  });
});

describe("claims y extractores", () => {
  it("principalFromClaims distingue usuario y máquina", () => {
    const u = principalFromClaims("bearer", {
      sub: "u",
      client_id: "web",
      scope: "a:b c:d",
      tid: "t",
      amr: ["pwd"],
      auth_time: 5,
      acr: ACR_MFA,
    });
    expect(u).toMatchObject({
      kind: "user",
      scopes: ["a:b", "c:d"],
      tenant: "t",
      authTime: 5,
      amr: ["pwd"],
    });
    expect(
      principalFromClaims(
        "bearer",
        { sub: "c", client_id: "c", roles: ["x:y"] },
        { permissionsClaim: "roles" },
      ),
    ).toMatchObject({ kind: "client", permissions: ["x:y"] });
    expect(() => principalFromClaims("bearer", {})).toThrow("MISSING_SUBJECT");
    expect(() => {
      assertUnbound({ cnf: { jkt: "x" } });
    }).toThrow(AuthenticationError);
    expect(() => {
      assertUnbound({});
    }).not.toThrow();
  });

  it("Authorization duplicada se trata como ausente; el token de captcha sale de la cabecera", () => {
    expect(
      bearerExtractor.extract(req({ authorization: ["Bearer " + "a".repeat(30)] })),
    ).toBeUndefined();
    expect(bearerExtractor.extract(req({ authorization: "Bearer corto" }))).toBeUndefined();
    expect(grs1Extractor.extract(req({ authorization: "GRS1-HMAC-SHA256 x" }))).toBeDefined();
    expect(captchaTokenOf(req({ "x-captcha-token": "t" }))).toBe("t");
  });

  it("guardianRequestFrom usa rawBody, o cuerpo vacío en métodos sin cuerpo", () => {
    expect(
      guardianRequestFrom({ method: "GET", url: "/a", headers: {}, ip: "1.1.1.1" }),
    ).toMatchObject({ target: "/a", ip: "1.1.1.1", body: new Uint8Array(0) });
    expect(
      guardianRequestFrom({
        method: "POST",
        originalUrl: "/b?x=1",
        headers: { "content-length": "3" },
      }).body,
    ).toBeUndefined();
    expect(
      guardianRequestFrom({
        method: "POST",
        headers: {},
        rawBody: Buffer.from("hi"),
        socket: { remoteAddress: "2.2.2.2" },
      }),
    ).toMatchObject({ target: "/", ip: "2.2.2.2" });
    expect(
      guardianRequestFrom({ method: "DELETE", headers: { "transfer-encoding": "chunked" } }).body,
    ).toBeUndefined();
  });

  it("readRawBody respeta el límite y acepta strings", async () => {
    expect((await readRawBody(Readable.from([Buffer.from("ab"), "cd"]), 10)).toString()).toBe(
      "abcd",
    );
    await expect(readRawBody(Readable.from([Buffer.alloc(11)]), 10)).rejects.toBeInstanceOf(
      BodyTooLargeError,
    );
    const failing = new Readable({
      read() {
        this.destroy(new Error("x"));
      },
    });
    await expect(readRawBody(failing, 10)).rejects.toMatchObject({ status: 503 });
  });
});

describe("captura del cuerpo crudo GRS-1", () => {
  const mk = (headers: Record<string, string>, chunks: Buffer[]) =>
    Object.assign(Readable.from(chunks), { headers, rawBody: undefined as Uint8Array | undefined });
  const res = (): { status: (c: number) => { end: () => void }; code: number } => {
    const r = {
      code: 0,
      status: (c: number) => {
        r.code = c;
        return { end: () => undefined };
      },
    };
    return r;
  };
  const run = async (
    headers: Record<string, string>,
    chunks: Buffer[],
    limit = 100,
  ): Promise<{ next: number; code: number; raw: unknown }> => {
    const q = mk(headers, chunks);
    const r = res();
    let next = 0;
    grsRawBodyMiddleware({ limitBytes: limit })(q as never, r, () => {
      next += 1;
    });
    await new Promise((x) => setTimeout(x, 20));
    return { next, code: r.code, raw: q.rawBody };
  };

  it("captura multipart/binario firmado y deja pasar el resto", async () => {
    const ok = await run(
      { authorization: "GRS1-HMAC-SHA256 x", "content-type": "multipart/form-data" },
      [Buffer.from("ab")],
    );
    expect(ok.next).toBe(1);
    expect(Buffer.from(ok.raw as Uint8Array).toString()).toBe("ab");
    expect((await run({ authorization: "Bearer x" }, [])).raw).toBeUndefined();
    const json = await run(
      { authorization: "GRS1-HMAC-SHA256 x", "content-type": "application/json" },
      [Buffer.from("{}")],
    );
    expect(json.raw).toBeUndefined(); // lo cubre rawBodySaver
    expect(json.next).toBe(1);
  });

  it("413 si excede el límite, 400 si falla la lectura", async () => {
    const h = { authorization: "GRS1-HMAC-SHA256 x", "content-type": "application/octet-stream" };
    expect((await run(h, [Buffer.alloc(200)])).code).toBe(413);
    const broken = Object.assign(
      new Readable({
        read() {
          this.destroy(new Error("x"));
        },
      }),
      { headers: h },
    );
    const r = res();
    grsRawBodyMiddleware({ limitBytes: 10 })(broken, r, () => undefined);
    await new Promise((x) => setTimeout(x, 20));
    expect(r.code).toBe(400);
  });

  it("rawBodySaver guarda una copia no enumerable", () => {
    const q: Record<string, unknown> = {};
    rawBodySaver(q, undefined, Buffer.from("zz"));
    expect(Buffer.from(q.rawBody as Uint8Array).toString()).toBe("zz");
    expect(Object.keys(q)).toEqual([]);
  });
});

describe("VerificationCache", () => {
  it("expira, invalida por etiqueta y respeta el tope duro", () => {
    let t = 100;
    const c = new VerificationCache<string>(2, 10, () => t);
    c.set("a", "A", ["x"]);
    c.set("b", "B", ["x", "y"]);
    expect(c.get("a")).toBe("A");
    c.invalidate("x");
    expect(c.size).toBe(0);
    c.set("a", "A", [], 105); // tope duro antes que el TTL
    t = 106;
    expect(c.get("a")).toBeUndefined();
    c.set("z", "Z", [], 50); // ya vencido en origen: no se guarda
    expect(c.size).toBe(0);
    c.set("1", "1", []);
    c.set("2", "2", []);
    c.set("3", "3", []);
    expect(c.size).toBe(2);
    expect(c.get("1")).toBeUndefined(); // LRU
    expect(() => new VerificationCache(1, 61, () => 0)).toThrow("INVALID_CACHE_PARAMS");
  });
});

describe("Bearer JWT con JWKS remota", () => {
  const jwks = (): void => {
    handler = (_q, res) => {
      json(res, 200, { keys: [keys.jwk] });
    };
  };
  const make = (): GuardianPipeline =>
    new GuardianPipeline({
      now: clock,
      credentials: [
        jwtCredential({
          jwksUri: `${base}/jwks.json`,
          issuer: ISS,
          audience: "api://orders",
          allowInsecureHttp: true,
        }),
      ],
    });

  it("acepta un token válido y arma el principal; el JWKS se cachea", async () => {
    jwks();
    const before = calls.length;
    const p = make();
    const token = await mint({ scope: "orders:read", permissions: ["orders:*"], acr: ACR_MFA });
    const a = await p.authenticate(req({ authorization: `Bearer ${token}` }));
    expect(a).toMatchObject({
      subject: "user-1",
      tenant: "t1",
      scopes: ["orders:read"],
      permissions: ["orders:*"],
    });
    await p.authenticate(req({ authorization: `Bearer ${token}` }));
    expect(calls.length - before).toBe(1);
  });

  it("rechaza audiencia errónea, token ligado (cnf), basura y http sin permiso", async () => {
    jwks();
    const p = make();
    const wrongAud = await mint({}, { audience: "api://otra" });
    await expect(
      p.authenticate(req({ authorization: `Bearer ${wrongAud}` })),
    ).rejects.toMatchObject({ status: 401 });
    const bound = await mint({ cnf: { jkt: "x" } });
    await expect(p.authenticate(req({ authorization: `Bearer ${bound}` }))).rejects.toMatchObject({
      message: "TOKEN_BOUND_UNSUPPORTED",
    });
    await expect(
      p.authenticate(req({ authorization: `Bearer ${"x".repeat(40)}` })),
    ).rejects.toMatchObject({ status: 401 });
    expect(() =>
      jwtCredential({ jwksUri: `${base}/jwks.json`, issuer: ISS, audience: "a" }),
    ).toThrow("INSECURE_JWKS_URI");
  });

  it("JWKS inaccesible: rechaza (fallo cerrado)", async () => {
    const p = new GuardianPipeline({
      now: clock,
      credentials: [
        jwtCredential({
          jwksUri: "http://127.0.0.1:1/jwks.json",
          issuer: ISS,
          audience: "api://orders",
          allowInsecureHttp: true,
          timeoutMs: 300,
        }),
      ],
    });
    const token = await mint();
    await expect(p.authenticate(req({ authorization: `Bearer ${token}` }))).rejects.toBeInstanceOf(
      Error,
    );
  });
});

describe("Bearer por introspección RFC 7662", () => {
  const active = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
    active: true,
    sub: "user-1",
    client_id: "web",
    scope: "orders:read",
    iss: ISS,
    aud: "api://orders",
    exp: now + 300,
    ...over,
  });
  const make = (
    extra: Partial<Parameters<typeof introspectionCredential>[0]> = {},
  ): { p: GuardianPipeline; cred: ReturnType<typeof introspectionCredential> } => {
    const cred = introspectionCredential({
      introspectionUrl: `${base}/introspect`,
      clientAuth: { authorization: "Basic abc" },
      now: clock,
      ...http,
      ...extra,
    });
    return { p: new GuardianPipeline({ credentials: [cred], now: clock }), cred };
  };
  const bearer = (): GuardianRequest => req({ authorization: `Bearer ${"t".repeat(30)}` });

  it("acepta activos, cachea y revoca por etiqueta", async () => {
    let n = 0;
    handler = (q, res, body) => {
      n += 1;
      expect(q.headers.authorization).toBe("Basic abc");
      expect(body).toContain("token=");
      json(res, 200, active());
    };
    const { p, cred } = make({ issuer: ISS, audience: "api://orders" });
    expect(await p.authenticate(bearer())).toMatchObject({
      subject: "user-1",
      scopes: ["orders:read"],
    });
    await p.authenticate(bearer());
    expect(n).toBe(1);
    cred.invalidate("web");
    await p.authenticate(bearer());
    expect(n).toBe(2);
  });

  it("inactivo, vencido, iss/aud erróneos, ligado: 401; 5xx y red caída: 503", async () => {
    const cases: [Record<string, unknown>, string][] = [
      [{ active: false }, "TOKEN_INACTIVE"],
      [active({ exp: now - 1 }), "TOKEN_EXPIRED"],
      [active({ exp: undefined }), "TOKEN_EXPIRED"],
      [active({ iss: "https://otro" }), "BAD_ISSUER"],
      [active({ aud: ["otra"] }), "BAD_AUDIENCE"],
      [active({ cnf: { jkt: "x" } }), "TOKEN_BOUND_UNSUPPORTED"],
    ];
    for (const [body, code] of cases) {
      handler = (_q, res) => {
        json(res, 200, body);
      };
      const { p } = make({ issuer: ISS, audience: "api://orders" });
      await expect(p.authenticate(bearer())).rejects.toMatchObject({ status: 401, message: code });
    }
    handler = (_q, res) => {
      json(res, 401, {});
    };
    await expect(make().p.authenticate(bearer())).rejects.toMatchObject({ status: 401 });
    handler = (_q, res) => {
      json(res, 500, {});
    };
    await expect(make().p.authenticate(bearer())).rejects.toMatchObject({ status: 503 });
    handler = (_q, res) => res.writeHead(200).end("no es json");
    await expect(make().p.authenticate(bearer())).rejects.toMatchObject({ status: 401 });
    const dead = make({ introspectionUrl: "http://127.0.0.1:1/x", timeoutMs: 300 });
    await expect(dead.p.authenticate(bearer())).rejects.toMatchObject({ status: 503 });
    expect(() =>
      make({ introspectionUrl: "http://x.example.com/i", allowInsecureHttp: false }),
    ).toThrow("INSECURE_URL");
  });

  it("una respuesta enorme es 503", async () => {
    handler = (_q, res) => res.writeHead(200).end("x".repeat(300_000));
    await expect(make().p.authenticate(bearer())).rejects.toMatchObject({ status: 503 });
  });
});

describe("API key GAK-1 vía credentials/status", () => {
  const ring = KeyRing.fromRootHex("11".repeat(32), { 1: "active" });
  const gen = generateApiKey(ring, {
    version: 1,
    tenant: "acme",
    client: "billing",
    generation: 1,
    env: "live",
  });
  let status: Record<string, unknown> = {};
  let statusCode = 200;
  let hits = 0;
  const view = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
    clientId: "billing",
    kid: gen.kid,
    status: "active",
    generation: 1,
    env: "live",
    masterKeyVersion: 1,
    tenant: "acme",
    scopes: ["orders:read"],
    graceUntil: null,
    expiresAt: null,
    ...over,
  });
  const make = (): { p: GuardianPipeline; cred: ReturnType<typeof apiKeyCredential> } => {
    const cred = apiKeyCredential({
      ring,
      statusUrl: `${base}/v1/credentials/status`,
      validatorAuth: () => Promise.resolve({ authorization: "Basic v" }),
      now: clock,
      ...http,
    });
    return { p: new GuardianPipeline({ credentials: [cred], now: clock }), cred };
  };
  const send = (key: string = gen.key): GuardianRequest => req({ "x-api-key": key });
  const serve = (): void => {
    hits = 0;
    handler = (q, res) => {
      hits += 1;
      expect(q.headers.authorization).toBe("Basic v");
      json(res, statusCode, status);
    };
  };

  it("valida, cachea 60 s y se invalida por revocación", async () => {
    status = view();
    statusCode = 200;
    serve();
    const { p, cred } = make();
    expect(await p.authenticate(send())).toMatchObject({
      kind: "client",
      clientId: "billing",
      tenant: "acme",
      scopes: ["orders:read"],
      kid: gen.kid,
    });
    await p.authenticate(send());
    expect(hits).toBe(1);
    cred.invalidate(gen.kid);
    await p.authenticate(send());
    expect(hits).toBe(2);
  });

  it("rechaza todo igual: formato, CRC, secreto falso, kid inexistente, revocada, expirada", async () => {
    serve();
    const { p } = make();
    status = view();
    statusCode = 200;
    const bad = gen.key.slice(0, -1) + (gen.key.endsWith("0") ? "1" : "0");
    for (const key of ["basura", bad]) {
      await expect(p.authenticate(send(key))).rejects.toMatchObject({ status: 401 });
    }
    const other = generateApiKey(ring, {
      version: 1,
      tenant: "acme",
      client: "otro",
      generation: 1,
      env: "live",
    });
    status = view({ kid: other.kid });
    await expect(p.authenticate(send(other.key))).rejects.toMatchObject({
      message: "INVALID_SECRET",
    });
    statusCode = 404;
    await expect(p.authenticate(send())).rejects.toMatchObject({ message: "KID_NOT_FOUND" });
    statusCode = 200;
    status = view({ status: "revoked" });
    await expect(p.authenticate(send())).rejects.toMatchObject({ message: "KEY_REVOKED" });
    status = view({ status: "suspended" });
    await expect(p.authenticate(send())).rejects.toMatchObject({ message: "KEY_INACTIVE" });
    status = view({ expiresAt: new Date((now - 5) * 1000).toISOString() });
    await expect(p.authenticate(send())).rejects.toMatchObject({ message: "KEY_EXPIRED" });
  });

  it("validador mal autenticado, respuesta rara o red caída: 503 (cerrado)", async () => {
    serve();
    const { p } = make();
    statusCode = 403;
    await expect(p.authenticate(send())).rejects.toMatchObject({ status: 503 });
    statusCode = 200;
    status = { nada: true };
    await expect(p.authenticate(send())).rejects.toMatchObject({ status: 503 });
    status = [] as unknown as Record<string, unknown>;
    await expect(p.authenticate(send())).rejects.toMatchObject({ status: 503 });
    const dead = new GuardianPipeline({
      now: clock,
      credentials: [
        apiKeyCredential({
          ring,
          statusUrl: "http://127.0.0.1:1/s",
          validatorAuth: {},
          timeoutMs: 300,
          ...http,
        }),
      ],
    });
    await expect(dead.authenticate(send())).rejects.toMatchObject({ status: 503 });
  });
});

describe("feed de revocaciones", () => {
  it("invalida por kid y clientId, pagina y avanza la posición", async () => {
    const seen: string[] = [];
    let page = 0;
    handler = (q, res) => {
      const since = Number(new URL(q.url ?? "", base).searchParams.get("since"));
      page += 1;
      if (page === 1) {
        json(res, 200, {
          events: Array.from({ length: 500 }, (_, i) => ({
            seq: since + i + 1,
            kid: `k${String(i)}`,
            clientId: "c",
          })),
        });
      } else {
        json(res, 200, { events: [{ seq: since + 1, kid: null, clientId: "last" }, "raro"] });
      }
    };
    const feed = new RevocationFeed({
      feedUrl: `${base}/v1/credentials/revocations`,
      validatorAuth: {},
      targets: [{ invalidate: (t) => seen.push(t) }],
      ...http,
    });
    expect(await feed.pollOnce()).toBe(501);
    expect(feed.position).toBe(501);
    expect(seen).toContain("k499");
    expect(seen).toContain("last");
  });

  it("respuesta inválida lanza; start/stop no deja timers y reporta errores", async () => {
    handler = (_q, res) => {
      json(res, 200, { nada: 1 });
    };
    const errors: unknown[] = [];
    const feed = new RevocationFeed({
      feedUrl: `${base}/f`,
      validatorAuth: {},
      targets: [],
      intervalMs: 20,
      onError: (e) => errors.push(e),
      since: 7,
      ...http,
    });
    await expect(feed.pollOnce()).rejects.toThrow("FEED_BAD_RESPONSE");
    feed.start();
    feed.start();
    await new Promise((r) => setTimeout(r, 120));
    feed.stop();
    feed.stop();
    expect(errors.length).toBeGreaterThan(0);
    await new Promise((r) => setTimeout(r, 40)); // deja terminar una pasada en vuelo
    const n = errors.length;
    await new Promise((r) => setTimeout(r, 60));
    expect(errors.length).toBe(n);
    expect(
      () => new RevocationFeed({ feedUrl: "http://x.example.com", validatorAuth: {}, targets: [] }),
    ).toThrow("INSECURE_URL");
  });
});

describe("Basic gcs1_", () => {
  const ring = KeyRing.fromRootHex("22".repeat(32), { 1: "active" });
  const secret = generateClientSecret();
  const record = {
    clientId: "portal",
    secretHashes: [clientSecretHash(ring, 1, secret)],
    version: 1,
    status: "active",
    scopes: ["portal:*"],
    expiresAt: null as number | null,
  };
  let lookups = 0;
  const make = (
    rec: Partial<typeof record> | null = {},
  ): { p: GuardianPipeline; cred: ReturnType<typeof basicCredential> } => {
    const cred = basicCredential({
      ring,
      now: clock,
      directory: {
        find: (id) => {
          lookups += 1;
          return Promise.resolve(
            rec === null || id !== "portal" ? undefined : { ...record, ...rec },
          );
        },
      },
    });
    return { p: new GuardianPipeline({ credentials: [cred], now: clock }), cred };
  };
  const basic = (id: string, s: string): GuardianRequest =>
    req({ authorization: `Basic ${Buffer.from(`${id}:${s}`).toString("base64")}` });

  it("acepta, cachea e invalida; rechaza todo lo demás con el mismo 401", async () => {
    const { p, cred } = make();
    expect(await p.authenticate(basic("portal", secret))).toMatchObject({
      clientId: "portal",
      scopes: ["portal:*"],
    });
    await p.authenticate(basic("portal", secret));
    expect(lookups).toBe(1);
    cred.invalidate("portal");
    await p.authenticate(basic("portal", secret));
    expect(lookups).toBe(2);
    for (const r of [
      basic("portal", generateClientSecret()),
      basic("nadie", secret),
      basic("portal", "no-es-gcs1"),
      req({ authorization: "Basic !!!" }),
      req({ authorization: `Basic ${Buffer.from("sin-dos-puntos").toString("base64")}` }),
    ]) {
      await expect(p.authenticate(r)).rejects.toMatchObject({ status: 401 });
    }
    await expect(
      make({ status: "suspended" }).p.authenticate(basic("portal", secret)),
    ).rejects.toMatchObject({ message: "CLIENT_INACTIVE" });
    await expect(
      make({ expiresAt: now - 1 }).p.authenticate(basic("portal", secret)),
    ).rejects.toMatchObject({ message: "CLIENT_EXPIRED" });
    await expect(make(null).p.authenticate(basic("portal", secret))).rejects.toMatchObject({
      message: "INVALID_CLIENT",
    });
  });
});

describe("GRS-1", () => {
  const key = Buffer.alloc(32, 9);
  const mk = (
    store: { consume: (k: string, ttl: number) => Promise<boolean> } = new MemoryNonceStore(clock),
    describeKid?: (kid: string) => { clientId: string; scopes: string[] } | undefined,
  ): GuardianPipeline =>
    new GuardianPipeline({
      now: clock,
      credentials: [
        grsCredential({
          keys: (kid) => (kid === "k" ? { alg: "hmac", key } : undefined),
          store,
          ...(describeKid === undefined ? {} : { describe: describeKid }),
        }),
      ],
    });
  const signed = (body: Buffer): GuardianRequest => {
    const s = signRequest({
      kid: "k",
      key: { alg: "hmac", key },
      ts: now,
      signedHeaders: ["host", "content-type"],
      request: {
        method: "POST",
        target: "/v1/x?a=1",
        headers: [
          ["host", "api.example.com"],
          ["content-type", "application/octet-stream"],
        ],
        body,
      },
    });
    return {
      method: "POST",
      target: "/v1/x?a=1",
      headers: {
        host: "api.example.com",
        "content-type": "application/octet-stream",
        authorization: s.authorization,
      },
      body,
    };
  };

  it("acepta un cuerpo binario cualquiera, rechaza replay y cuerpo alterado", async () => {
    const p = mk(undefined, (kid) =>
      kid === "k" ? { clientId: "svc", scopes: ["orders:write"] } : undefined,
    );
    const body = Buffer.from([0, 255, 1, 2, 3]);
    const r = signed(body);
    expect(await p.authenticate(r)).toMatchObject({
      clientId: "svc",
      scopes: ["orders:write"],
      kid: "k",
    });
    await expect(p.authenticate({ ...r })).rejects.toMatchObject({ message: "REPLAYED_NONCE" });
    await expect(p.authenticate({ ...signed(body), body: Buffer.from([9]) })).rejects.toMatchObject(
      { message: "INVALID_SIGNATURE" },
    );
  });

  it("sin cuerpo crudo falla cerrado; sin describe el sujeto es el kid; describe desconoce el kid", async () => {
    await expect(
      mk().authenticate({ ...signed(Buffer.alloc(0)), body: undefined }),
    ).rejects.toMatchObject({ status: 503, message: "RAW_BODY_UNAVAILABLE" });
    expect(await mk().authenticate(signed(Buffer.alloc(0)))).toMatchObject({
      subject: "k",
      scopes: [],
    });
    await expect(
      mk(undefined, () => undefined).authenticate(signed(Buffer.alloc(0))),
    ).rejects.toMatchObject({ message: "UNKNOWN_KID" });
  });

  it("store de nonces caído: 503", async () => {
    const down = { consume: () => Promise.reject(new Error("redis")) };
    await expect(mk(down).authenticate(signed(Buffer.alloc(1)))).rejects.toMatchObject({
      status: 503,
    });
  });

  it("usa rawHeaders cuando existen", async () => {
    const r = signed(Buffer.alloc(0));
    const raw = [
      "Host",
      "api.example.com",
      "Content-Type",
      "application/octet-stream",
      "Authorization",
      String(r.headers.authorization),
    ];
    expect(await mk().authenticate({ ...r, rawHeaders: raw })).toMatchObject({ kid: "k" });
  });
});

describe("siteverify", () => {
  const o = { siteverifyUrl: "", secret: "secreta-falsa", ...http };
  it("acepta success:true y manda secreta, token e ip", async () => {
    let got = "";
    handler = (_q, res, body) => {
      got = body;
      json(res, 200, { success: true, action: "login" });
    };
    const url = `${base}/siteverify`;
    expect(
      await verifyCaptchaSiteverify(
        { ...o, siteverifyUrl: url },
        { token: "tok", remoteIp: "1.2.3.4" },
      ),
    ).toEqual({ success: true, action: "login" });
    expect(JSON.parse(got)).toEqual({
      secret: "secreta-falsa",
      response: "tok",
      remoteip: "1.2.3.4",
      idempotency_key: expect.stringMatching(/^[0-9a-f-]{36}$/) as unknown,
    });
    handler = (_q, res) => {
      json(res, 200, { success: true });
    };
    expect(await verifyCaptchaSiteverify({ ...o, siteverifyUrl: url }, { token: "tok" })).toEqual({
      success: true,
    });
  });

  it("falla cerrado: sin token, sin secreta, rechazo, 5xx, red", async () => {
    const url = `${base}/siteverify`;
    await expect(
      verifyCaptchaSiteverify({ ...o, siteverifyUrl: url }, { token: undefined }),
    ).rejects.toMatchObject({ message: "CAPTCHA_MISSING", status: 401 });
    await expect(
      verifyCaptchaSiteverify({ ...o, siteverifyUrl: url }, { token: "x".repeat(5000) }),
    ).rejects.toMatchObject({ status: 401 });
    await expect(
      verifyCaptchaSiteverify({ ...o, siteverifyUrl: url, secret: "" }, { token: "t" }),
    ).rejects.toMatchObject({ status: 503 });
    handler = (_q, res) => {
      json(res, 200, { success: false, "error-codes": ["timeout-or-duplicate"] });
    };
    await expect(
      verifyCaptchaSiteverify({ ...o, siteverifyUrl: url }, { token: "t" }),
    ).rejects.toMatchObject({ message: "CAPTCHA_FAILED" });
    handler = (_q, res) => {
      json(res, 502, {});
    };
    await expect(
      verifyCaptchaSiteverify({ ...o, siteverifyUrl: url }, { token: "t" }),
    ).rejects.toMatchObject({ status: 503 });
    await expect(
      verifyCaptchaSiteverify(
        { ...o, siteverifyUrl: "http://127.0.0.1:1/x", timeoutMs: 300 },
        { token: "t" },
      ),
    ).rejects.toMatchObject({ status: 503 });
    await expect(
      verifyCaptchaSiteverify(
        { siteverifyUrl: "http://x.example.com", secret: "s" },
        { token: "t" },
      ),
    ).rejects.toThrow("INSECURE_URL");
  });
});

describe("siteverify 1.13: acción, hostnames, failMode y origen del cliente", () => {
  const o = { siteverifyUrl: "", secret: "secreta-falsa", ...http };
  const verify = (
    extra: Partial<CaptchaVerifyOptions>,
    input: Partial<CaptchaVerifyInput> = {},
  ): Promise<CaptchaResult> =>
    verifyCaptchaSiteverify(
      { ...o, siteverifyUrl: `${base}/siteverify`, ...extra },
      { token: "t", ...input },
    );
  const answer = (body: Record<string, unknown>): void => {
    handler = (_q, res) => {
      json(res, 200, body);
    };
  };

  it("exige la acción y el hostname (con comodín, sin apex)", async () => {
    answer({ success: true, action: "login", hostname: "App.example.com", cdata: "x1" });
    await expect(
      verify({ expectedAction: "login", hostnames: ["*.example.com"] }),
    ).resolves.toEqual({
      success: true,
      action: "login",
      hostname: "App.example.com",
      cdata: "x1",
    });
    await expect(verify({ expectedAction: "reset" })).rejects.toMatchObject({ status: 401 });
    await expect(verify({ hostnames: ["example.com"] })).rejects.toMatchObject({ status: 401 });
    await expect(verify({ hostnames: [] })).rejects.toMatchObject({ status: 401 });
    answer({ success: true, hostname: "example.com" });
    await expect(verify({ hostnames: ["*.example.com"] })).rejects.toMatchObject({ status: 401 });
    await expect(verify({ expectedAction: "login" })).rejects.toMatchObject({ status: 401 });
  });

  it("failMode open solo deja pasar cuando no hay respuesta; nunca un rechazo ni sin token", async () => {
    let passes = 0;
    const open = { failMode: "open" as const, onFailOpen: () => (passes += 1) };
    answer({ success: false });
    await expect(verify(open)).rejects.toMatchObject({ status: 401 });
    handler = (_q, res) => {
      json(res, 502, {});
    };
    await expect(verify(open)).resolves.toEqual({ success: true, failOpen: true });
    await expect(
      verify({ ...open, siteverifyUrl: "http://127.0.0.1:1/x", timeoutMs: 300 }),
    ).resolves.toMatchObject({ failOpen: true });
    await expect(verify(open, { token: undefined })).rejects.toMatchObject({ status: 401 });
    await expect(verify({ ...open, secret: "" })).rejects.toMatchObject({ status: 503 });
    await expect(verify({ failMode: "closed" })).rejects.toMatchObject({ status: 503 });
    expect(passes).toBe(2);
  });

  it("idempotency_key explícita; origen del cliente solo con credencial o forwardUserAgent", async () => {
    let body: Record<string, unknown> = {};
    let headers: Record<string, unknown> = {};
    handler = (req, res, raw) => {
      body = JSON.parse(raw) as Record<string, unknown>;
      headers = req.headers;
      json(res, 200, { success: true });
    };
    await verify({}, { idempotencyKey: "k-1", userAgent: "ua-final", remoteIp: "1.2.3.4" });
    expect(body.idempotency_key).toBe("k-1");
    expect(body).not.toHaveProperty("remoteua");
    expect(headers).not.toHaveProperty("x-guardian-client-ip");
    await verify(
      { forwardUserAgent: true, clientCredential: { authorization: "Basic eDp5" } },
      { userAgent: "ua-final", remoteIp: "1.2.3.4" },
    );
    expect(body.remoteua).toBe("ua-final");
    expect(headers).toMatchObject({
      authorization: "Basic eDp5",
      "x-guardian-client-ip": "1.2.3.4",
      "x-guardian-client-user-agent": "ua-final",
    });
  });
});

describe("permisos de recurso (oleada 18b)", () => {
  it("gramática ampliada: 1 a 4 segmentos, `_`, comodín solo al final", () => {
    for (const ok of ["orders", "orders:read", "orders:items:read", "a_b:c-d:*"]) {
      expect(isValidResourcePermissionKey(ok)).toBe(true);
    }
    for (const bad of ["", "Orders:read", "orders:*:read", "orders:re*", "*:read", "a:b:c:d:e"]) {
      expect(isValidResourcePermissionKey(bad)).toBe(false);
      expect(resourcePermissionMatches(bad, bad)).toBe(false);
    }
  });

  it("el comodín cubre por prefijo de segmentos y nunca otro recurso", () => {
    expect(resourcePermissionMatches("orders:*", "orders:read")).toBe(true);
    expect(resourcePermissionMatches("orders:*", "orders:items:read")).toBe(true);
    expect(resourcePermissionMatches("orders:items:*", "orders:items:read")).toBe(true);
    expect(resourcePermissionMatches("orders:items:*", "orders:read")).toBe(false);
    expect(resourcePermissionMatches("orders:*", "ordersx:read")).toBe(false);
    expect(resourcePermissionMatches("orders:read", "orders:*")).toBe(false);
    expect(resourcePermissionMatches("orders:read", "orders:write")).toBe(false);
    expect(allResourcePermissionsGranted(["orders:*"], ["orders:read", "orders:items:read"])).toBe(
      true,
    );
    expect(allResourcePermissionsGranted([], ["orders:read"])).toBe(false);
  });

  describe("política con audiencia", () => {
    const withAud = (aud: unknown, permissions: string[]) =>
      defineCredential({
        extractor: bearerExtractor,
        verifier: { verify: () => Promise.resolve({ sub: "u", aud, permissions }) },
        resolver: { resolve: (c, t) => principalFromClaims(t, c) },
      });
    const bearer = req({ authorization: `Bearer ${"a".repeat(30)}` });
    const policy = leaf({
      audience: "https://api.example.com",
      resourcePermissions: ["orders:read"],
    });

    it("pasa con la audiencia y el permiso del recurso", async () => {
      const pipe = new GuardianPipeline({
        credentials: [withAud(["https://api.example.com"], ["orders:*"])],
        now: clock,
      });
      await expect(evaluatePolicy(pipe, bearer, policy)).resolves.toMatchObject({ subject: "u" });
    });

    it("rechaza un token emitido para otro recurso aunque traiga el permiso", async () => {
      const pipe = new GuardianPipeline({
        credentials: [withAud("https://other.example.com", ["orders:read"])],
        now: clock,
      });
      await expect(evaluatePolicy(pipe, bearer, policy)).rejects.toMatchObject({
        status: 403,
        message: "AUDIENCE_MISMATCH",
      });
    });

    it("rechaza sin el permiso y sin claim `aud`", async () => {
      const noPerm = new GuardianPipeline({
        credentials: [withAud(["https://api.example.com"], ["orders:write"])],
        now: clock,
      });
      await expect(evaluatePolicy(noPerm, bearer, policy)).rejects.toMatchObject({
        message: "PERMISSION_DENIED",
      });
      const noAud = new GuardianPipeline({
        credentials: [withAud(undefined, ["orders:read"])],
        now: clock,
      });
      await expect(evaluatePolicy(noAud, bearer, policy)).rejects.toMatchObject({
        message: "AUDIENCE_MISMATCH",
      });
    });

    it("una hoja solo con `audience` sigue siendo vacía (deny por defecto)", async () => {
      const pipe = new GuardianPipeline({
        credentials: [withAud(["https://api.example.com"], [])],
        now: clock,
      });
      await expect(
        evaluatePolicy(pipe, bearer, leaf({ audience: "https://api.example.com" })),
      ).rejects.toMatchObject({ message: "NO_POLICY_DECLARED" });
    });
  });
});
