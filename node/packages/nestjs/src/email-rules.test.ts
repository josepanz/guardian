import "reflect-metadata";
import type { Server } from "node:http";
import { Body, Controller, Get, Post, type INestApplication } from "@nestjs/common";
import { Test } from "@nestjs/testing";
import request from "supertest";
import { afterEach, describe, expect, it } from "vitest";
import { EmailRulesClient } from "@josepanz/guardian-core";
import { CheckEmail, EmailRulesModule, readEmail } from "./index.js";

@Controller("users")
class UsersController {
  @Post()
  @CheckEmail({ ruleset: "alta-usuarios" })
  create(@Body() body: { email: string }): { ok: boolean; email: string } {
    return { ok: true, email: body.email };
  }

  @Get("probe")
  @CheckEmail({ ruleset: "alta-usuarios", field: "query.email" })
  probe(): { ok: boolean } {
    return { ok: true };
  }
}

const srv = (a: INestApplication): Server => a.getHttpServer() as Server;

const verdict = (decision: "allow" | "deny" | "fail") => () =>
  Promise.resolve(
    decision === "fail"
      ? new Response("{}", { status: 503 })
      : new Response(JSON.stringify({ decision, reason: "rule", ruleId: "interna", version: 1 }), {
          status: 200,
        }),
  );

describe("EmailRulesModule / @CheckEmail", () => {
  let app: INestApplication | undefined;
  afterEach(async () => {
    await app?.close();
    app = undefined;
  });

  async function boot(client: EmailRulesClient): Promise<INestApplication> {
    const moduleRef = await Test.createTestingModule({
      imports: [EmailRulesModule.forRoot({ client })],
      controllers: [UsersController],
    }).compile();
    app = moduleRef.createNestApplication();
    await app.init();
    return app;
  }

  it("permitido: llega al handler", async () => {
    const a = await boot(new EmailRulesClient({ request: verdict("allow") }));
    await request(srv(a)).post("/users").send({ email: "ana@example.com" }).expect(201);
  });

  it("no permitido: 422 genérico sin regla ni motivo", async () => {
    const a = await boot(new EmailRulesClient({ request: verdict("deny") }));
    const res = await request(srv(a)).post("/users").send({ email: "x@example.org" }).expect(422);
    expect(res.body).toMatchObject({ error: "email_not_allowed" });
    expect(JSON.stringify(res.body)).not.toMatch(/interna/);
  });

  it("alias rechazado por el servicio: 422 genérico, sin revelar la política ni la forma canónica", async () => {
    const a = await boot(
      new EmailRulesClient({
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
      }),
    );
    const res = await request(srv(a))
      .post("/users")
      .send({ email: "ana+x@example.com" })
      .expect(422);
    expect(res.body).toMatchObject({ error: "email_not_allowed" });
    expect(JSON.stringify(res.body)).not.toMatch(/alias|canonical|ana@/);
  });

  it("lee el email de la query si se indica; sin email, fallo cerrado", async () => {
    const a = await boot(new EmailRulesClient({ request: verdict("allow") }));
    await request(srv(a)).get("/users/probe?email=ana@example.com").expect(200);
    const b = await boot(new EmailRulesClient({ request: verdict("deny") }));
    await request(srv(b)).get("/users/probe").expect(422);
  });

  it("servicio caído: closed bloquea, open permite, shadow nunca bloquea", async () => {
    const closed = await boot(new EmailRulesClient({ request: verdict("fail") }));
    await request(srv(closed)).post("/users").send({ email: "a@example.com" }).expect(422);
    await app?.close();
    const open = await boot(new EmailRulesClient({ request: verdict("fail"), failMode: "open" }));
    await request(srv(open)).post("/users").send({ email: "a@example.com" }).expect(201);
    await app?.close();
    const shadow = await boot(new EmailRulesClient({ request: verdict("deny"), mode: "shadow" }));
    await request(srv(shadow)).post("/users").send({ email: "a@example.com" }).expect(201);
  });

  it("readEmail: solo fuentes conocidas y strings", () => {
    expect(readEmail({ body: { email: "a@example.com" } }, "body.email")).toBe("a@example.com");
    expect(readEmail({ body: { email: 5 } }, "body.email")).toBe("");
    expect(readEmail({ secret: { email: "x" } }, "secret.email")).toBe("");
    expect(readEmail({ body: { a: { b: "x" } } }, "body.a.b")).toBe("");
    expect(readEmail({}, "body.email")).toBe("");
  });
});
