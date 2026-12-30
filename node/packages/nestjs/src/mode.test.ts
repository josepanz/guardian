// Modo off | shadow | enforce, `@AllowedClients` y captcha con modo en el adapter NestJS.
import "reflect-metadata";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { Controller, Get, Post, type INestApplication } from "@nestjs/common";
import { Test } from "@nestjs/testing";
import request from "supertest";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import {
  defineCredential,
  principalFromClaims,
  type GuardianLogEvent,
  type GuardianMode,
} from "@josepanz/guardian-core";
import {
  AccessMode,
  AllowedClients,
  Authenticated,
  GuardianModule,
  OptionalPrincipal,
  Public,
  RequirePermissions,
  type Principal,
} from "./index.js";
import { GuardianCaptchaModule, RequireCaptcha } from "./captcha.js";

const keys = defineCredential({
  extractor: {
    type: "api_key",
    extract: (r) => {
      const v = r.headers["x-api-key"];
      return typeof v === "string" ? v : undefined;
    },
  },
  verifier: {
    verify: (k) =>
      k === "bad"
        ? Promise.reject(new Error("secreto-interno"))
        : Promise.resolve({ sub: k, client_id: k, scope: "orders:read" }),
  },
  resolver: { resolve: (c, t) => principalFromClaims(t, c) },
});

@Controller("m")
@AllowedClients("svc-a", "svc-b")
class ModeController {
  @Get("class") @Authenticated() byClass(@OptionalPrincipal() p?: Principal): string {
    return p?.clientId ?? "anon";
  }
  @Get("method") @Authenticated() @AllowedClients("svc-b") byMethod(): string {
    return "method";
  }
  @Get("nobody") @Authenticated() @AllowedClients() nobody(): string {
    return "nobody";
  }
  @Get("perm") @RequirePermissions("orders:write") perm(): string {
    return "perm";
  }
  @Get("off") @Authenticated() @AccessMode("off") off(@OptionalPrincipal() p?: Principal): string {
    return p === undefined ? "no-principal" : "principal";
  }
  @Get("shadow") @RequirePermissions("x:y") @AccessMode("shadow") shadow(): string {
    return "shadow";
  }
  @Get("open") @Public() open(): string {
    return "open";
  }
  @Get("item/:id") @RequirePermissions("x:y") @AccessMode("shadow") item(): string {
    return "item";
  }
}

@Controller("c")
class CaptchaController {
  @Post("check") @Public() @RequireCaptcha() check(): string {
    return "ok";
  }
  @Post("open") @Public() @RequireCaptcha({ failMode: "open" }) open(): string {
    return "ok";
  }
  @Post("action") @Public() @RequireCaptcha("reset") action(): string {
    return "ok";
  }
  @Post("shadow") @Public() @AccessMode("shadow") @RequireCaptcha() shadow(): string {
    return "ok";
  }
}

let app: INestApplication;
const srv = (): Server => app.getHttpServer() as Server;
afterEach(async () => {
  await app.close();
});

async function boot(
  opts: { mode?: GuardianMode; extra?: unknown[] } = {},
): Promise<GuardianLogEvent[]> {
  const events: GuardianLogEvent[] = [];
  const mod = await Test.createTestingModule({
    imports: [
      GuardianModule.forRoot({
        credentials: [keys],
        ...(opts.mode === undefined ? {} : { mode: opts.mode }),
        log: (e) => events.push(e),
      }),
      ...((opts.extra as never[] | undefined) ?? []),
    ],
    controllers: opts.extra === undefined ? [ModeController] : [ModeController, CaptchaController],
  }).compile();
  app = mod.createNestApplication();
  await app.init();
  return events;
}

describe("enforce (default): compatibilidad y allowlist", () => {
  it("sin configurar nada se comporta como siempre", async () => {
    const events = await boot();
    const s = request(srv());
    await s.get("/m/class").expect(401);
    await s.get("/m/class").set("x-api-key", "svc-a").expect(200, "svc-a");
    await s.get("/m/open").expect(200);
    expect(events).toEqual([]);
  });

  it("allowlist: clase aplica; método REEMPLAZA; vacío = nadie; 403 genérico", async () => {
    await boot();
    const s = request(srv());
    await s.get("/m/class").set("x-api-key", "svc-b").expect(200);
    const denied = await s.get("/m/class").set("x-api-key", "otro").expect(403);
    expect(JSON.stringify(denied.body)).not.toContain("CLIENT_NOT");
    await s.get("/m/method").set("x-api-key", "svc-a").expect(403);
    await s.get("/m/method").set("x-api-key", "svc-b").expect(200);
    await s.get("/m/nobody").set("x-api-key", "svc-b").expect(403);
  });

  it("un decorador mal armado lanza al declararlo", () => {
    expect(() => AllowedClients("")).toThrow("GUARDIAN_ALLOWED_CLIENTS_INVALID");
    expect(() => AccessMode("monitor" as GuardianMode)).toThrow("GUARDIAN_MODE_INVALID");
  });
});

describe("shadow y off", () => {
  it("shadow del módulo: nada se rechaza, se registra sin secretos", async () => {
    const events = await boot({ mode: "shadow" });
    const s = request(srv());
    await s.get("/m/class").expect(200, "anon");
    await s.get("/m/class").set("x-api-key", "bad").expect(200, "anon");
    await s.get("/m/class").set("x-api-key", "otro").expect(200, "otro"); // allowlist: principal expuesto
    await s.get("/m/perm").set("x-api-key", "svc-a").expect(200);
    expect(events.map((e) => [e.check, e.result, e.reason])).toEqual([
      ["access", "deny", "NO_CREDENTIAL"],
      ["access", "deny", "INVALID_CREDENTIAL"],
      ["allowed-clients", "deny", "CLIENT_NOT_ALLOWED"],
      ["access", "deny", "PERMISSION_DENIED"],
    ]);
    expect(events[2]).toMatchObject({ clientId: "otro", route: "GET /m/class" });
    expect(JSON.stringify(events)).not.toContain("secreto-interno");
  });

  it("shadow por ruta sobre un módulo enforce; la plantilla de la ruta va al log", async () => {
    const events = await boot();
    const s = request(srv());
    await s.get("/m/shadow").set("x-api-key", "svc-a").expect(200, "shadow");
    await s.get("/m/item/123?token=abc").set("x-api-key", "svc-a").expect(200);
    await s.get("/m/perm").set("x-api-key", "svc-a").expect(403);
    expect(events[1]?.route).toBe("GET /m/item/:id");
    expect(JSON.stringify(events)).not.toContain("abc");
  });

  it("shadow con credencial válida registra allow y expone el principal", async () => {
    const events = await boot({ mode: "shadow" });
    await request(srv()).get("/m/method").set("x-api-key", "svc-b").expect(200);
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({ result: "allow", clientId: "svc-b" });
  });

  it("off: no verifica ni expone principal (por ruta y para todo el módulo)", async () => {
    await boot();
    await request(srv()).get("/m/off").set("x-api-key", "svc-a").expect(200, "no-principal");
    await app.close();
    const events = await boot({ mode: "off" });
    await request(srv()).get("/m/perm").expect(200);
    await request(srv()).get("/m/class").set("x-api-key", "otro").expect(200, "anon");
    expect(events).toEqual([]);
  });

  it("un modo inválido impide arrancar", async () => {
    await expect(boot({ mode: "monitor" as GuardianMode })).rejects.toThrow(
      "GUARDIAN_MODE_INVALID",
    );
    app = (await Test.createTestingModule({}).compile()).createNestApplication();
  });
});

describe("captcha con modo", () => {
  let server: Server;
  let url = "";
  beforeAll(async () => {
    server = createServer((_q, res) => {
      res.setHeader("content-type", "application/json").end(JSON.stringify({ success: false }));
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

  it("por ruta: la acción se exige y failMode open solo cubre al servidor caído", async () => {
    const down = GuardianCaptchaModule.forRoot({
      siteverifyUrl: "http://127.0.0.1:1/x",
      secret: "falsa",
      allowInsecureHttp: true,
      timeoutMs: 300,
      onFailOpen: () => undefined,
    });
    await boot({ extra: [down] });
    await request(srv()).post("/c/open").set("X-Captcha-Token", "t").expect(201);
    await request(srv()).post("/c/open").expect(401);
    await request(srv()).post("/c/check").set("X-Captcha-Token", "t").expect(503);
    await app.close();
    const wrong = createServer((_q, res) => {
      res
        .setHeader("content-type", "application/json")
        .end(JSON.stringify({ success: true, action: "login" }));
    });
    await new Promise<void>((r) => wrong.listen(0, "127.0.0.1", r));
    const siteverifyUrl = `http://127.0.0.1:${String((wrong.address() as AddressInfo).port)}/v`;
    await boot({
      extra: [
        GuardianCaptchaModule.forRoot({ siteverifyUrl, secret: "s", allowInsecureHttp: true }),
      ],
    });
    await request(srv()).post("/c/check").set("X-Captcha-Token", "t").expect(201);
    await request(srv()).post("/c/action").set("X-Captcha-Token", "t").expect(401);
    wrong.closeAllConnections();
    wrong.close();
  });

  it("enforce rechaza; shadow por ruta deja pasar y registra; off del módulo no consulta", async () => {
    const events: GuardianLogEvent[] = [];
    const captcha = (mode?: GuardianMode): unknown =>
      GuardianCaptchaModule.forRoot({
        siteverifyUrl: url,
        secret: "falsa",
        allowInsecureHttp: true,
        ...(mode === undefined ? {} : { mode }),
        log: (e) => events.push(e),
      });
    await boot({ extra: [captcha()] });
    await request(srv()).post("/c/check").set("X-Captcha-Token", "t").expect(401);
    await request(srv()).post("/c/shadow").set("X-Captcha-Token", "t").expect(201);
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({ check: "captcha", result: "deny", route: "POST /c/shadow" });
    await app.close();
    await boot({ extra: [captcha("off")] });
    await request(srv()).post("/c/check").expect(201);
    await app.close();
    await boot({ extra: [captcha("shadow")] });
    await request(srv()).post("/c/check").expect(201);
  });
});
