import express, { type Express } from "express";
import request from "supertest";
import { describe, expect, it, vi } from "vitest";
import { EmailRulesClient } from "@josepanz/guardian-core";
import { emailRules } from "./index.js";

const verdict =
  (decision: "allow" | "deny" | "fail"): (() => Promise<Response>) =>
  () =>
    decision === "fail"
      ? Promise.resolve(new Response("{}", { status: 503 }))
      : Promise.resolve(
          new Response(
            JSON.stringify({ decision, reason: "rule", ruleId: "interna", version: 1 }),
            {
              status: 200,
            },
          ),
        );

function appWith(client: EmailRulesClient, email?: (req: express.Request) => unknown): Express {
  const app = express();
  app.use(express.json());
  app.post(
    "/signup",
    emailRules({ client, ruleset: "alta-usuarios", ...(email === undefined ? {} : { email }) }),
    (_req, res) => {
      res.status(201).json({ ok: true });
    },
  );
  return app;
}

describe("emailRules (Express)", () => {
  it("email permitido: pasa al handler", async () => {
    const client = new EmailRulesClient({ request: verdict("allow") });
    await request(appWith(client)).post("/signup").send({ email: "ana@example.com" }).expect(201);
  });

  it("email no permitido: 422 genérico sin regla ni motivo", async () => {
    const client = new EmailRulesClient({ request: verdict("deny") });
    const res = await request(appWith(client))
      .post("/signup")
      .send({ email: "x@example.org" })
      .expect(422);
    expect(res.body).toEqual({ error: "email_not_allowed" });
    expect(JSON.stringify(res.body)).not.toMatch(/interna|rule/);
  });

  it("alias rechazado por el servicio: 422 genérico, sin revelar la política ni la forma canónica", async () => {
    const client = new EmailRulesClient({
      request: () =>
        Promise.resolve(
          new Response(
            JSON.stringify({
              decision: "deny",
              reason: "alias-not-allowed",
              matchedBy: "alias-policy",
              canonicalEmail: "ana@example.com",
              version: 1,
            }),
            { status: 200 },
          ),
        ),
    });
    const res = await request(appWith(client))
      .post("/signup")
      .send({ email: "ana+x@example.com" })
      .expect(422);
    expect(res.body).toEqual({ error: "email_not_allowed" });
  });

  it("sin email o de otro tipo se trata como inválido (fallo cerrado)", async () => {
    const request1 = vi.fn(verdict("deny"));
    const client = new EmailRulesClient({ request: request1 });
    await request(appWith(client)).post("/signup").send({ email: 5 }).expect(422);
    await request(appWith(client)).post("/signup").send({}).expect(422);
  });

  it("servicio caído: failMode closed bloquea y open permite", async () => {
    const closed = new EmailRulesClient({ request: verdict("fail") });
    await request(appWith(closed)).post("/signup").send({ email: "a@example.com" }).expect(422);
    const open = new EmailRulesClient({ request: verdict("fail"), failMode: "open" });
    await request(appWith(open)).post("/signup").send({ email: "a@example.com" }).expect(201);
  });

  it("shadow: nunca bloquea", async () => {
    const client = new EmailRulesClient({ request: verdict("deny"), mode: "shadow" });
    await request(appWith(client)).post("/signup").send({ email: "x@example.org" }).expect(201);
  });

  it("extractor propio y ruleset inválido llega al manejador de errores", async () => {
    const client = new EmailRulesClient({ request: verdict("allow") });
    const app = express();
    app.use(express.json());
    app.get(
      "/q",
      emailRules({ client, ruleset: "Mal Code", email: (r) => r.query.email }),
      (_req, res) => {
        res.send("ok");
      },
    );
    app.use(
      (_e: unknown, _req: express.Request, res: express.Response, next: express.NextFunction) => {
        res.status(500).json({ error: "config", forwarded: typeof next });
      },
    );
    await request(app).get("/q?email=a@example.com").expect(500);
  });
});
