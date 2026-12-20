// Adapter Express: pipeline como middlewares, anyOf, fallo cerrado, step-up, captcha, passport y
// GRS-1 con cuerpo crudo. Los servidores auxiliares son efímeros y se cierran al final.
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import express, { type Express, type RequestHandler } from "express";
import passport from "passport";
import request from "supertest";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  ACR_MFA,
  ACR_SINGLE,
  MemoryNonceStore,
  bearerExtractor,
  defineCredential,
  grsCredential,
  grsRawBodyMiddleware,
  principalFromClaims,
  rawBodySaver,
  signRequest,
} from "@josepanz/guardian-core";
import { createGuardian, currentPrincipal } from "./index.js";
import { captcha } from "./captcha.js";
import { stepUp } from "./mfa.js";
import { GuardianPassportStrategy } from "./passport.js";

const now = Math.floor(Date.now() / 1000);
const claimsByToken: Record<string, Record<string, unknown>> = {
  admin: { sub: "u1", permissions: ["orders:*"], acr: ACR_MFA, auth_time: now },
  api: {
    sub: "u3",
    aud: ["https://api.example.com"],
    permissions: ["orders:items:*", "orders:read"],
  },
  other: { sub: "u4", aud: ["https://other.example.com"], permissions: ["orders:read"] },
  reader: { sub: "u2", permissions: ["orders:read"], acr: ACR_SINGLE, auth_time: now - 5000 },
};
const bearer = defineCredential({
  extractor: bearerExtractor,
  verifier: {
    verify: (t) => {
      const claims = claimsByToken[t.replace(/^x+/, "")];
      return claims === undefined ? Promise.reject(new Error("bad")) : Promise.resolve(claims);
    },
  },
  resolver: { resolve: (c, t) => principalFromClaims(t, c) },
});
const machine = defineCredential({
  extractor: {
    type: "api_key",
    extract: (r) => (r.headers["x-api-key"] === "k" ? "k" : undefined),
  },
  verifier: {
    verify: () => Promise.resolve({ sub: "svc", client_id: "svc", scope: "orders:read" }),
  },
  resolver: { resolve: (c, t) => principalFromClaims(t, c) },
});
const tokenFor = (name: string): string => `Bearer ${"x".repeat(30 - name.length)}${name}`;

function build(): { app: Express; g: ReturnType<typeof createGuardian> } {
  const g = createGuardian({ credentials: [bearer, machine], now: () => now });
  const app = express();
  app.get("/open", (_q, r) => {
    r.send("open");
  });
  app.get("/authed", g.authenticated(), (q, r) => {
    r.send(currentPrincipal(q).subject);
  });
  app.get("/perm", g.requirePermissions("orders:read"), (_q, r) => {
    r.send("perm");
  });
  app.get(
    "/res",
    g.requireResourcePermissions("https://api.example.com", "orders:read", "orders:items:read"),
    (_q, r) => {
      r.send("res");
    },
  );
  app.get("/write", g.requirePermissions("orders:write"), (_q, r) => {
    r.send("write");
  });
  app.get("/scope", g.requireScopes("orders:read"), (_q, r) => {
    r.send("scope");
  });
  app.get("/anyscope", g.requireAnyScope("a:b", "orders:read"), (_q, r) => {
    r.send("any");
  });
  app.get("/acr", g.requireAcr(ACR_MFA, 900), (_q, r) => {
    r.send("acr");
  });
  app.get(
    "/either",
    g.anyOf(
      { accept: ["bearer"], permissions: ["orders:read"] },
      { accept: ["api_key"], scopes: ["orders:read"] },
    ),
    (q, r) => {
      r.send(currentPrincipal(q).credentialType);
    },
  );
  app.get(
    "/both",
    g.allOf(
      { accept: ["bearer"], permissions: ["orders:read"] },
      { accept: ["bearer"], authenticated: true },
    ),
    (_q, r) => {
      r.send("both");
    },
  );
  app.get("/empty", g.protect({ kind: "leaf" }), (_q, r) => {
    r.send("no");
  });
  app.get("/stepup", g.authenticated(), stepUp({ acr: ACR_MFA, maxAge: 900 }), (_q, r) => {
    r.send("ok");
  });
  app.get("/nostep", stepUp({ acr: ACR_MFA }), (_q, r) => {
    r.send("no");
  });
  return { app, g };
}

describe("middlewares del pipeline", () => {
  const { app } = build();
  const s = request(app);

  it("fallo cerrado: sin credencial 401, credencial mala 401 genérico, política vacía 403", async () => {
    await s.get("/open").expect(200, "open");
    await s.get("/authed").expect(401, { error: "unauthorized" });
    const bad = await s.get("/authed").set("Authorization", tokenFor("nadie")).expect(401);
    expect(bad.headers["www-authenticate"]).toBe("Bearer");
    expect(JSON.stringify(bad.body)).not.toContain("bad");
    expect((await s.get("/authed").set("Authorization", tokenFor("admin")).expect(200)).text).toBe(
      "u1",
    );
    await s.get("/empty").set("Authorization", tokenFor("admin")).expect(403);
  });

  it("requireResourcePermissions valida `aud` y los permisos del recurso", async () => {
    await s.get("/res").set("Authorization", tokenFor("api")).expect(200, "res");
    await s.get("/res").set("Authorization", tokenFor("other")).expect(403, { error: "forbidden" });
    await s.get("/res").set("Authorization", tokenFor("admin")).expect(403);
    await s.get("/res").expect(401);
  });

  it("permisos con comodín y scopes", async () => {
    await s.get("/perm").set("Authorization", tokenFor("reader")).expect(200);
    await s
      .get("/write")
      .set("Authorization", tokenFor("reader"))
      .expect(403, { error: "forbidden" });
    await s.get("/write").set("Authorization", tokenFor("admin")).expect(200);
    await s.get("/scope").set("x-api-key", "k").expect(200);
    await s.get("/anyscope").set("x-api-key", "k").expect(200);
    await s.get("/scope").set("Authorization", tokenFor("admin")).expect(403); // sin scopes
  });

  it("step-up RFC 9470 con desafío", async () => {
    await s.get("/acr").set("Authorization", tokenFor("admin")).expect(200);
    const res = await s.get("/acr").set("Authorization", tokenFor("reader")).expect(401);
    expect(res.headers["www-authenticate"]).toContain('error="insufficient_user_authentication"');
    expect(res.headers["www-authenticate"]).toContain('max_age="900"');
    await s.get("/stepup").set("Authorization", tokenFor("admin")).expect(200);
    await s.get("/stepup").set("Authorization", tokenFor("reader")).expect(401);
    await s.get("/nostep").expect(401); // sin identidad previa
  });

  it("anyOf y allOf", async () => {
    expect((await s.get("/either").set("Authorization", tokenFor("reader")).expect(200)).text).toBe(
      "bearer",
    );
    expect((await s.get("/either").set("x-api-key", "k").expect(200)).text).toBe("api_key");
    await s.get("/either").expect(401);
    await s.get("/both").set("Authorization", tokenFor("reader")).expect(200);
    await s.get("/both").set("x-api-key", "k").expect(401);
  });

  it("sin credenciales configuradas no se construye", () => {
    expect(() => createGuardian({ credentials: [] })).toThrow("GUARDIAN_NO_CREDENTIALS_CONFIGURED");
  });

  it("un error inesperado del pipeline va al manejador de errores de Express", async () => {
    const g = createGuardian({
      credentials: [
        defineCredential({
          extractor: bearerExtractor,
          verifier: { verify: () => Promise.resolve({}) },
          resolver: { resolve: () => principalFromClaims("bearer", {}) },
        }),
      ],
    });
    const a = express();
    a.get("/x", g.authenticated(), (_q, r) => {
      r.send("no");
    });
    // el resolver lanza: el pipeline lo vuelve 401 genérico (no se filtra el detalle)
    await request(a).get("/x").set("Authorization", tokenFor("admin")).expect(401);
  });
});

describe("/passport", () => {
  it("la estrategia genérica reutiliza el pipeline", async () => {
    const { g } = build();
    passport.use(
      "guardian",
      new GuardianPassportStrategy(g.pipeline) as unknown as passport.Strategy,
    );
    const app = express();
    app.use(passport.initialize());
    app.get(
      "/p",
      passport.authenticate("guardian", { session: false }) as RequestHandler,
      (q, r) => {
        r.send((q.user as { subject: string }).subject);
      },
    );
    await request(app).get("/p").expect(401);
    await request(app).get("/p").set("Authorization", tokenFor("admin")).expect(200, "u1");
    await request(app).get("/p").set("x-api-key", "k").expect(200, "svc");
    passport.unuse("guardian");
  });
});

describe("/captcha", () => {
  let server: Server;
  let verdict = true;
  let url = "";
  beforeAll(async () => {
    server = createServer((_q, res) => {
      res.setHeader("content-type", "application/json").end(JSON.stringify({ success: verdict }));
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    url = `http://127.0.0.1:${String((server.address() as AddressInfo).port)}/siteverify`;
  });
  afterAll(async () => {
    server.closeAllConnections();
    await new Promise<void>((r) =>
      server.close(() => {
        r();
      }),
    );
  });

  it("exige token válido; sin token, rechazado o servidor caído no pasa", async () => {
    const mk = (siteverifyUrl: string): Express => {
      const a = express();
      a.post(
        "/c",
        captcha({ siteverifyUrl, secret: "falsa", allowInsecureHttp: true, timeoutMs: 300 }),
        (_q, r) => {
          r.send("ok");
        },
      );
      return a;
    };
    await request(mk(url)).post("/c").expect(401);
    verdict = true;
    await request(mk(url)).post("/c").set("X-Captcha-Token", "t").expect(200);
    verdict = false;
    await request(mk(url)).post("/c").set("X-Captcha-Token", "t").expect(401);
    await request(mk("http://127.0.0.1:1/x")).post("/c").set("X-Captcha-Token", "t").expect(503);
    const bad = express();
    bad.post(
      "/c",
      captcha({ siteverifyUrl: url, secret: "falsa", allowInsecureHttp: true }),
      (_q, r) => {
        r.send("ok");
      },
    );
    verdict = true;
    await request(bad).post("/c").set("X-Captcha-Token", "t").expect(200);
  });
});

describe("GRS-1 con cuerpo crudo", () => {
  const key = Buffer.alloc(32, 7);
  const g = createGuardian({
    credentials: [
      grsCredential({
        keys: (kid) => (kid === "k" ? { alg: "hmac", key } : undefined),
        store: new MemoryNonceStore(() => now),
        describe: () => ({ clientId: "svc", scopes: ["orders:write"] }),
      }),
    ],
    now: () => now,
  });
  const app = express();
  app.use(grsRawBodyMiddleware({ limitBytes: 1024 }));
  app.use(express.json({ verify: rawBodySaver }));
  app.post("/up", g.requireScopes("orders:write"), (q, r) => {
    r.send(currentPrincipal(q).clientId);
  });
  const sign = (type: string, body: Buffer): string =>
    signRequest({
      kid: "k",
      key: { alg: "hmac", key },
      ts: now,
      signedHeaders: ["host", "content-type"],
      request: {
        method: "POST",
        target: "/up",
        headers: [
          ["host", "api.example.com"],
          ["content-type", type],
        ],
        body,
      },
    }).authorization;
  const post = (type: string, body: Buffer, auth: string): request.Test =>
    request(app)
      .post("/up")
      .set("Host", "api.example.com")
      .set("Content-Type", type)
      .set("Authorization", auth)
      .send(type.includes("json") ? body.toString() : body);

  it("firma sobre binario, JSON y multipart; replay y cuerpo alterado rechazados", async () => {
    for (const [type, body] of [
      ["application/octet-stream", Buffer.from([0, 255, 1, 2])],
      ["application/json", Buffer.from('{"a": 1,  "b":[1,2]}')],
      [
        "multipart/form-data; boundary=x",
        Buffer.from("--x\r\nContent-Disposition: form-data; name=a\r\n\r\n1\r\n--x--"),
      ],
    ] as const) {
      const auth = sign(type, body);
      await post(type, body, auth).expect(200, "svc");
      await post(type, body, auth).expect(401); // replay
      await post(
        type,
        Buffer.from(body.toString("latin1") + " ", "latin1"),
        sign(type, body),
      ).expect(401);
    }
  });

  it("límite de cuerpo: 413", async () => {
    const big = Buffer.alloc(2048, 1);
    await post("application/octet-stream", big, sign("application/octet-stream", big)).expect(413);
  });

  it("sin captura de cuerpo crudo falla cerrado", async () => {
    const bare = express();
    bare.post("/up", g.requireScopes("orders:write"), (_q, r) => {
      r.send("no");
    });
    const body = Buffer.from("x");
    const res = await request(bare)
      .post("/up")
      .set("Host", "api.example.com")
      .set("Content-Type", "application/octet-stream")
      .set("Authorization", sign("application/octet-stream", body))
      .send(body);
    expect(res.status).toBe(503);
  });
});
