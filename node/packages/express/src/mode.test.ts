// Modo off | shadow | enforce, `with({ allowedClients })` y captcha con modo en el adapter Express.
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import express, { type Express } from "express";
import request from "supertest";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  defineCredential,
  principalFromClaims,
  type GuardianLogEvent,
  type GuardianMode,
} from "@josepanz/guardian-core";
import { createGuardian, getPrincipal } from "./index.js";
import { captcha } from "./captcha.js";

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

function build(mode?: GuardianMode): { app: Express; events: GuardianLogEvent[] } {
  const events: GuardianLogEvent[] = [];
  const g = createGuardian({
    credentials: [keys],
    ...(mode === undefined ? {} : { mode }),
    log: (e) => events.push(e),
  });
  const app = express();
  const who = (q: express.Request, r: express.Response): void => {
    r.send(getPrincipal(q)?.clientId ?? "anon");
  };
  app.get("/open", g.authenticated(), who);
  app.get("/only-a", g.with({ allowedClients: ["svc-a"] }).requireScopes("orders:read"), who);
  app.get("/nobody", g.with({ allowedClients: [] }).authenticated(), who);
  app.get("/off", g.with({ mode: "off" }).authenticated(), who);
  app.get("/shadow/:id", g.with({ mode: "shadow" }).requireScopes("x:y"), who);
  app.get("/write", g.requireScopes("orders:write"), who);
  return { app, events };
}

describe("enforce (default) y allowlist", () => {
  it("sin configurar nada se comporta como siempre", async () => {
    const { app, events } = build();
    await request(app).get("/open").expect(401);
    await request(app).get("/open").set("x-api-key", "svc-a").expect(200, "svc-a");
    await request(app).get("/write").set("x-api-key", "svc-a").expect(403);
    expect(events).toEqual([]);
  });

  it("allowlist: 403 genérico si no está; vacío = nadie; with() no altera el original", async () => {
    const { app } = build();
    await request(app).get("/only-a").set("x-api-key", "svc-a").expect(200, "svc-a");
    const r = await request(app).get("/only-a").set("x-api-key", "svc-b").expect(403);
    expect(r.body).toEqual({ error: "forbidden" });
    await request(app).get("/nobody").set("x-api-key", "svc-a").expect(403);
    await request(app).get("/open").set("x-api-key", "svc-b").expect(200);
  });

  it("opciones inválidas lanzan al armar", () => {
    const g = createGuardian({ credentials: [keys] });
    expect(() => g.with({ allowedClients: ["a", ""] })).toThrow("GUARDIAN_ALLOWED_CLIENTS_INVALID");
    expect(() => g.with({ mode: "monitor" as GuardianMode })).toThrow("GUARDIAN_MODE_INVALID");
    expect(() => createGuardian({ credentials: [keys], mode: "x" as GuardianMode })).toThrow(
      "GUARDIAN_MODE_INVALID",
    );
  });
});

describe("shadow y off", () => {
  it("shadow global: nada se rechaza, se registra sin secretos ni query", async () => {
    const { app, events } = build("shadow");
    await request(app).get("/open").expect(200, "anon");
    await request(app).get("/open").set("x-api-key", "bad").expect(200, "anon");
    await request(app).get("/only-a").set("x-api-key", "svc-b").expect(200, "svc-b");
    await request(app).get("/write").set("x-api-key", "svc-a").expect(200, "anon");
    await request(app).get("/shadow/9?token=abc").expect(200);
    expect(events.map((e) => [e.check, e.result, e.reason])).toEqual([
      ["access", "deny", "NO_CREDENTIAL"],
      ["access", "deny", "INVALID_CREDENTIAL"],
      ["allowed-clients", "deny", "CLIENT_NOT_ALLOWED"],
      ["access", "deny", "SCOPE_MISSING"],
      ["access", "deny", "NO_CREDENTIAL"],
    ]);
    expect(events[2]).toMatchObject({ clientId: "svc-b", route: "GET /only-a" });
    expect(events[4]?.route).toBe("GET /shadow/:id");
    expect(JSON.stringify(events)).not.toMatch(/secreto-interno|abc/);
  });

  it("shadow por ruta sobre enforce, y off por ruta", async () => {
    const { app, events } = build();
    await request(app).get("/shadow/1").expect(200, "anon");
    expect(events).toHaveLength(1);
    await request(app).get("/off").set("x-api-key", "svc-a").expect(200, "anon");
    expect(events).toHaveLength(1);
  });

  it("shadow válido registra allow y expone el principal", async () => {
    const { app, events } = build("shadow");
    await request(app).get("/open").set("x-api-key", "svc-a").expect(200, "svc-a");
    expect(events[0]).toMatchObject({ result: "allow", clientId: "svc-a" });
  });

  it("off global: no verifica ni expone principal", async () => {
    const { app, events } = build("off");
    await request(app).get("/write").set("x-api-key", "svc-a").expect(200, "anon");
    expect(events).toEqual([]);
  });

  it("un error no esperado del pipeline en enforce llega al manejador de Express", async () => {
    const g = createGuardian({ credentials: [keys] });
    const app = express();
    app.get("/x", g.protect({ kind: "anyOf", nodes: [] }), (_q, r) => {
      r.send("no");
    });
    await request(app).get("/x").expect(403);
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

  const mk = (mode?: GuardianMode, events: GuardianLogEvent[] = []): Express => {
    const a = express();
    a.post(
      "/c/:id",
      captcha({
        siteverifyUrl: url,
        secret: "falsa",
        allowInsecureHttp: true,
        ...(mode === undefined ? {} : { mode }),
        log: (e) => events.push(e),
      }),
      (_q, r) => {
        r.send("ok");
      },
    );
    return a;
  };

  it("expectedAction rechaza y failMode open solo cubre al servidor caído", async () => {
    const down = express();
    down.post(
      "/c",
      captcha({
        siteverifyUrl: "http://127.0.0.1:1/x",
        secret: "falsa",
        allowInsecureHttp: true,
        timeoutMs: 300,
        failMode: "open",
        onFailOpen: () => undefined,
      }),
      (_q, r) => {
        r.send("ok");
      },
    );
    await request(down).post("/c").set("X-Captcha-Token", "t").expect(200);
    await request(down).post("/c").expect(401);
  });

  it("enforce rechaza; shadow registra y deja pasar; off no consulta", async () => {
    await request(mk()).post("/c/1").set("X-Captcha-Token", "t").expect(401);
    const events: GuardianLogEvent[] = [];
    await request(mk("shadow", events)).post("/c/1").set("X-Captcha-Token", "t").expect(200);
    expect(events[0]).toMatchObject({ check: "captcha", result: "deny", route: "POST /c/:id" });
    await request(mk("off", events)).post("/c/1").expect(200);
    expect(events).toHaveLength(1);
    expect(() => mk("x" as GuardianMode)).toThrow("GUARDIAN_MODE_INVALID");
  });
});
