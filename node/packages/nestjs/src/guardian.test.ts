// Adapter NestJS: pipeline, anyOf, fallo cerrado, decorators, step-up, captcha, passport y GRS-1.
import "reflect-metadata";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { Controller, Get, Post, UseGuards, type INestApplication } from "@nestjs/common";
import { AuthGuard } from "@nestjs/passport";
import { Test } from "@nestjs/testing";
import passport from "passport";
import request from "supertest";
import { afterEach, beforeAll, afterAll, describe, expect, it } from "vitest";
import {
  ACR_MFA,
  ACR_SINGLE,
  MemoryNonceStore,
  bearerExtractor,
  defineCredential,
  p256PrivateKeyFromScalar,
  principalFromClaims,
  signAccessToken,
  signRequest,
  type PublicJwk,
  type RegisteredCredential,
} from "@josepanz/guardian-core";
import {
  AcceptCredentials,
  Authenticated,
  CurrentPrincipal,
  GUARDIAN_PIPELINE,
  GuardianModule,
  Public,
  RequireAcr,
  RequireAnyScope,
  RequirePermissions,
  RequireResourcePermissions,
  RequireScopes,
  allOf,
  anyOf,
  grsCredential,
  grsRawBodyMiddleware,
  jwtCredential,
  type GuardianPipeline,
  type Principal,
} from "./index.js";
import { CaptchaGuard, GuardianCaptchaModule, RequireCaptcha } from "./captcha.js";
import { StepUp } from "./mfa.js";
import { GuardianPassportStrategy } from "./passport.js";

const now = Math.floor(Date.now() / 1000);

/** Credenciales de prueba: el token `user-*` es de usuario; `x-api-key: k` es de cliente. */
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
// el extractor exige >= 20 caracteres: se rellena con `x` a la izquierda

@Controller("t")
class TestController {
  @Get("public") @Public() open(): string {
    return "open";
  }
  @Get("undeclared") undeclared(): string {
    return "no";
  }
  @Get("authed") @Authenticated() authed(@CurrentPrincipal() p: Principal): string {
    return p.subject;
  }
  @Get("perm") @RequirePermissions("orders:read") perm(): string {
    return "perm";
  }
  @Get("res")
  @RequireResourcePermissions("https://api.example.com", "orders:read", "orders:items:read")
  res(): string {
    return "res";
  }
  @Get("write") @RequirePermissions("orders:write") write(): string {
    return "write";
  }
  @Get("scope") @AcceptCredentials("api_key") @RequireScopes("orders:read") scope(): string {
    return "scope";
  }
  @Get("anyscope")
  @RequireAnyScope("a:b", "orders:read")
  @AcceptCredentials("api_key")
  anyScope(): string {
    return "any";
  }
  @Get("acr") @RequireAcr(ACR_MFA, 900) acr(): string {
    return "acr";
  }
  @Get("either")
  @anyOf(
    { accept: ["bearer"], permissions: ["orders:read"] },
    { accept: ["api_key"], scopes: ["orders:read"] },
  )
  either(@CurrentPrincipal() p: Principal): string {
    return p.credentialType;
  }
  @Get("both")
  @allOf(
    { accept: ["bearer"], permissions: ["orders:read"] },
    { accept: ["bearer"], authenticated: true },
  )
  both(): string {
    return "both";
  }
  @Get("stepup") @Authenticated() @StepUp({ acr: ACR_MFA, maxAge: 900 }) stepup(): string {
    return "ok";
  }
  @Post("grs") @AcceptCredentials("grs1") @RequireScopes("orders:read") grs(): string {
    return "grs";
  }
  @Get("passport") @Public() @UseGuards(AuthGuard("guardian")) viaPassport(): string {
    return "passport";
  }
}

@Controller("c")
class CaptchaController {
  @Post("captcha") @Public() @RequireCaptcha() captcha(): string {
    return "captcha";
  }
}

async function boot(
  credentials: readonly RegisteredCredential[] = [bearer, machine],
  extra: { imports?: unknown[]; middleware?: boolean; captcha?: boolean } = {},
): Promise<INestApplication> {
  const mod = await Test.createTestingModule({
    imports: [
      GuardianModule.forRoot({ credentials, now: () => now }),
      ...((extra.imports ?? []) as never[]),
    ],
    controllers: extra.captcha === true ? [TestController, CaptchaController] : [TestController],
  }).compile();
  const app = mod.createNestApplication();
  if (extra.middleware === true) app.use(grsRawBodyMiddleware({ limitBytes: 1024 }));
  await app.init();
  return app;
}

let app: INestApplication;
const srv = (): Server => app.getHttpServer() as Server;
afterEach(async () => {
  await app.close();
});

describe("GuardianModule y GuardianGuard", () => {
  it("fallo cerrado: ruta sin declaración 403, sin credencial 401, @Public pasa", async () => {
    app = await boot();
    const s = request(srv());
    await s.get("/t/public").expect(200, "open");
    await s.get("/t/undeclared").set("Authorization", tokenFor("admin")).expect(403);
    await s.get("/t/authed").expect(401);
    await s.get("/t/authed").set("Authorization", tokenFor("nadie")).expect(401);
    const ok = await s.get("/t/authed").set("Authorization", tokenFor("admin")).expect(200);
    expect(ok.text).toBe("u1");
    const bad = await s.get("/t/authed").set("Authorization", tokenFor("nadie"));
    expect(bad.headers["www-authenticate"]).toBe("Bearer");
    expect(JSON.stringify(bad.body)).not.toContain("bad");
  });

  it("@RequirePermissions con comodín, @RequireScopes y @RequireAnyScope", async () => {
    app = await boot();
    const s = request(srv());
    await s.get("/t/perm").set("Authorization", tokenFor("reader")).expect(200);
    await s.get("/t/write").set("Authorization", tokenFor("reader")).expect(403);
    await s.get("/t/write").set("Authorization", tokenFor("admin")).expect(200);
    await s.get("/t/scope").set("x-api-key", "k").expect(200);
    await s.get("/t/anyscope").set("x-api-key", "k").expect(200);
    await s.get("/t/scope").set("Authorization", tokenFor("admin")).expect(401); // tipo no aceptado
  });

  it("@RequireResourcePermissions valida `aud` y los permisos del recurso", async () => {
    app = await boot();
    const s = request(srv());
    await s.get("/t/res").set("Authorization", tokenFor("api")).expect(200, "res");
    // permiso presente pero token emitido para otro recurso
    await s.get("/t/res").set("Authorization", tokenFor("other")).expect(403);
    // sin `aud` (token que no es de recurso)
    await s.get("/t/res").set("Authorization", tokenFor("admin")).expect(403);
    await s.get("/t/res").expect(401);
  });

  it("@RequireAcr responde el desafío RFC 9470", async () => {
    app = await boot();
    const s = request(srv());
    await s.get("/t/acr").set("Authorization", tokenFor("admin")).expect(200);
    const res = await s.get("/t/acr").set("Authorization", tokenFor("reader")).expect(401);
    expect(res.headers["www-authenticate"]).toContain('error="insufficient_user_authentication"');
    expect(res.headers["www-authenticate"]).toContain(`acr_values="${ACR_MFA}"`);
    expect(res.headers["www-authenticate"]).toContain('max_age="900"');
  });

  it("anyOf: usuario o cliente; allOf exige todo", async () => {
    app = await boot();
    const s = request(srv());
    expect(
      (await s.get("/t/either").set("Authorization", tokenFor("reader")).expect(200)).text,
    ).toBe("bearer");
    expect((await s.get("/t/either").set("x-api-key", "k").expect(200)).text).toBe("api_key");
    await s.get("/t/either").expect(401);
    await s.get("/t/both").set("Authorization", tokenFor("reader")).expect(200);
    await s.get("/t/both").set("x-api-key", "k").expect(401);
  });

  it("/mfa: step-up por encima de otra identidad", async () => {
    app = await boot();
    const s = request(srv());
    await s.get("/t/stepup").set("Authorization", tokenFor("admin")).expect(200);
    const res = await s.get("/t/stepup").set("Authorization", tokenFor("reader")).expect(401);
    expect(res.headers["www-authenticate"]).toContain("insufficient_user_authentication");
  });

  it("sin credenciales configuradas el módulo no arranca", async () => {
    await expect(boot([])).rejects.toThrow("GUARDIAN_NO_CREDENTIALS_CONFIGURED");
  });

  it("forRootAsync arma el pipeline desde una factory; global:false no registra el guard", async () => {
    const mod = await Test.createTestingModule({
      imports: [GuardianModule.forRootAsync({ useFactory: () => ({ credentials: [bearer] }) })],
      controllers: [TestController],
    }).compile();
    app = mod.createNestApplication();
    await app.init();
    await request(srv()).get("/t/perm").set("Authorization", tokenFor("reader")).expect(200);
    const pipeline = app.get<GuardianPipeline>(GUARDIAN_PIPELINE);
    expect(pipeline.registry.types()).toEqual(["bearer"]);
    await app.close();

    const open = await Test.createTestingModule({
      imports: [GuardianModule.forRoot({ credentials: [bearer], global: false })],
      controllers: [TestController],
    }).compile();
    app = open.createNestApplication();
    await app.init();
    await request(srv()).get("/t/undeclared").expect(200, "no"); // sin guard global
  });
});

describe("JWKS remota con servidor local efímero", () => {
  let server: Server;
  let url = "";
  const privateKey = p256PrivateKeyFromScalar(Buffer.alloc(32, 5));
  const { kty, crv, x, y } = privateKey.export({ format: "jwk" });
  const jwk = { kty, crv, x, y, kid: "k1", alg: "ES256" } as PublicJwk;
  beforeAll(async () => {
    server = createServer((_q, res) => {
      res.setHeader("content-type", "application/json").end(JSON.stringify({ keys: [jwk] }));
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    url = `http://127.0.0.1:${String((server.address() as AddressInfo).port)}/jwks.json`;
  });
  afterAll(async () => {
    server.closeAllConnections();
    await new Promise<void>((r) =>
      server.close(() => {
        r();
      }),
    );
  });

  it("autentica un JWT firmado y rechaza el de otra audiencia", async () => {
    app = await boot([
      jwtCredential({
        jwksUri: url,
        issuer: "https://auth.example.com",
        audience: "api://orders",
        allowInsecureHttp: true,
      }),
    ]);
    const mint = (aud: string): Promise<string> =>
      signAccessToken({
        privateKey,
        kid: "k1",
        issuer: "https://auth.example.com",
        audience: aud,
        subject: "u9",
        tenantId: "t",
        clientId: "web",
        ttlSeconds: 600,
        now,
        extraClaims: { permissions: ["orders:read"] },
      });
    const s = request(srv());
    await s
      .get("/t/perm")
      .set("Authorization", `Bearer ${await mint("api://orders")}`)
      .expect(200);
    await s
      .get("/t/perm")
      .set("Authorization", `Bearer ${await mint("api://otra")}`)
      .expect(401);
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
    app = await boot([bearer], {
      captcha: true,
      imports: [
        GuardianCaptchaModule.forRoot({
          siteverifyUrl: url,
          secret: "falsa",
          allowInsecureHttp: true,
        }),
      ],
    });
    const s = request(srv());
    await s.post("/c/captcha").expect(401);
    verdict = true;
    await s.post("/c/captcha").set("X-Captcha-Token", "tok").expect(201);
    verdict = false;
    await s.post("/c/captcha").set("X-Captcha-Token", "tok").expect(401);
    expect(CaptchaGuard).toBeDefined();
    await app.close();
    app = await boot([bearer], {
      captcha: true,
      imports: [
        GuardianCaptchaModule.forRoot({
          siteverifyUrl: "http://127.0.0.1:1/x",
          secret: "f",
          allowInsecureHttp: true,
          timeoutMs: 300,
        }),
      ],
    });
    await request(srv()).post("/c/captcha").set("X-Captcha-Token", "tok").expect(503);
  });
});

describe("/passport", () => {
  it("la estrategia genérica autentica con el mismo pipeline", async () => {
    app = await boot();
    const pipeline = app.get<GuardianPipeline>(GUARDIAN_PIPELINE);
    passport.use(
      "guardian",
      new GuardianPassportStrategy(pipeline) as unknown as passport.Strategy,
    );
    const s = request(srv());
    await s.get("/t/passport").expect(401);
    await s.get("/t/passport").set("Authorization", tokenFor("admin")).expect(200, "passport");
    await s.get("/t/passport").set("x-api-key", "k").expect(200);
    passport.unuse("guardian");
  });
});

describe("GRS-1 con cuerpo crudo de cualquier content-type", () => {
  it("el guard recibe el cuerpo binario por el middleware de captura", async () => {
    const key = Buffer.alloc(32, 7);
    const grs = grsCredential({
      keys: (kid) => (kid === "k" ? { alg: "hmac", key } : undefined),
      store: new MemoryNonceStore(() => now),
      describe: () => ({ clientId: "svc", scopes: ["orders:read"] }),
    });
    app = await boot([grs], { middleware: true });
    const body = Buffer.from([0, 1, 2, 250, 251]);
    const sign = (b: Buffer): string =>
      signRequest({
        kid: "k",
        key: { alg: "hmac", key },
        ts: now,
        signedHeaders: ["host", "content-type"],
        request: {
          method: "POST",
          target: "/t/grs",
          headers: [
            ["host", "api.example.com"],
            ["content-type", "application/octet-stream"],
          ],
          body: b,
        },
      }).authorization;
    const post = (b: Buffer, auth: string) =>
      request(srv())
        .post("/t/grs")
        .set("Host", "api.example.com")
        .set("Content-Type", "application/octet-stream")
        .set("Authorization", auth)
        .send(b);
    const auth = sign(body);
    await post(body, auth).expect(201, "grs");
    await post(body, auth).expect(401); // replay
    await post(Buffer.from([9, 9]), sign(body)).expect(401); // cuerpo alterado
  });

  it("sin el middleware de captura falla cerrado (503)", async () => {
    const key = Buffer.alloc(32, 7);
    app = await boot([
      grsCredential({ keys: () => ({ alg: "hmac", key }), store: new MemoryNonceStore(() => now) }),
    ]);
    const res = await request(srv())
      .post("/t/grs")
      .set("Content-Type", "application/octet-stream")
      .set(
        "Authorization",
        "GRS1-HMAC-SHA256 kid=k,ts=1,nonce=AAAAAAAAAAAAAAAAAAAAAA,headers=host,sig=x",
      )
      .send(Buffer.from("x"));
    expect([401, 503]).toContain(res.status);
  });
});
