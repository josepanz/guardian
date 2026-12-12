// Adapter BFF de NestJS: las cuatro rutas de `guardian-react` bajo el guard global (fail-closed),
// cookies `__Host-`/`__Secure-`, Origin, CSRF y refresh contra un auth-server simulado.
import "reflect-metadata";
import type { Server } from "node:http";
import type { INestApplication } from "@nestjs/common";
import { Test } from "@nestjs/testing";
import request from "supertest";
import { afterEach, describe, expect, it } from "vitest";
import {
  KeyRing,
  b64uEncode,
  defineCredential,
  bearerExtractor,
  principalFromClaims,
  type FetchLike,
} from "@josepanz/guardian-core";
import { GuardianModule } from "./index.js";
import { GuardianBffModule } from "./bff.js";

const ORIGIN = "https://app.example.com";
const ring = KeyRing.fromRootHex("44".repeat(32), { 1: "active" });
const ACCESS = `${b64uEncode(Buffer.from("{}"))}.${b64uEncode(Buffer.from(JSON.stringify({ sub: "u1", sid: "s1", permissions: ["a:b"] })))}.sig`;
let app: INestApplication | undefined;
afterEach(async () => {
  await app?.close();
});

async function boot(fetch: FetchLike): Promise<Server> {
  const never = defineCredential({
    extractor: bearerExtractor,
    verifier: { verify: () => Promise.reject(new Error("no se usa")) },
    resolver: { resolve: (c: Record<string, unknown>, t) => principalFromClaims(t, c) },
  });
  const mod = await Test.createTestingModule({
    imports: [
      GuardianModule.forRoot({ credentials: [never] }), // guard global: las rutas BFF son @Public
      GuardianBffModule.forRoot({
        authServerUrl: "https://auth.example.com",
        clientAuth: { authorization: "Basic Yg==" },
        allowedOrigins: [ORIGIN],
        csrf: { ring, version: 1 },
        fetch,
      }),
    ],
  }).compile();
  app = mod.createNestApplication();
  await app.init();
  return app.getHttpServer() as Server;
}

const auth: FetchLike = (url) => {
  if (url.endsWith("/userinfo")) {
    return Promise.resolve(new Response(JSON.stringify({ sub: "u1" }), { status: 200 }));
  }
  if (url.endsWith("/oauth2/token")) {
    return Promise.resolve(
      new Response(JSON.stringify({ access_token: "AT2", expires_in: 600, refresh_token: "RT2" })),
    );
  }
  return Promise.resolve(new Response("{}", { status: 200 }));
};

describe("GuardianBffModule", () => {
  it("GET /v1/session con cookie: identidad; sin cookie: 401", async () => {
    const srv = await boot(auth);
    const ok = await request(srv)
      .get("/v1/session")
      .set("Cookie", `__Host-gdn_at=${ACCESS}`)
      .expect(200);
    expect(ok.body).toMatchObject({ subject: "u1", permissions: ["a:b"] });
    expect(ok.headers["cache-control"]).toBe("no-store");
    await request(srv).get("/v1/session").expect(401);
  });

  it("refresh responde 204 (no 201) y rota las cookies; sin Origin 403", async () => {
    const srv = await boot(auth);
    const cookie = `__Host-gdn_at=${ACCESS}; __Secure-gdn_rt=RT1`;
    const res = await request(srv)
      .post("/v1/session/refresh")
      .set("Origin", ORIGIN)
      .set("Cookie", cookie)
      .expect(204);
    const set = res.headers["set-cookie"] as unknown as string[];
    expect(set[0]).toContain("__Host-gdn_at=AT2; Path=/;");
    expect(set[1]).toContain("__Secure-gdn_rt=RT2; Path=/v1/session;");
    await request(srv).post("/v1/session/refresh").set("Cookie", cookie).expect(403);
  });

  it("logout exige el CSRF emitido por /csrf y borra las cookies", async () => {
    const srv = await boot(auth);
    const cookie = `__Host-gdn_at=${ACCESS}; __Secure-gdn_rt=RT1`;
    const csrf = (await request(srv).get("/v1/session/csrf").set("Cookie", cookie).expect(200))
      .body as {
      csrfToken: string;
    };
    await request(srv)
      .post("/v1/session/logout")
      .set("Origin", ORIGIN)
      .set("Cookie", cookie)
      .expect(403);
    const res = await request(srv)
      .post("/v1/session/logout")
      .set("Origin", ORIGIN)
      .set("X-CSRF-Token", csrf.csrfToken)
      .set("Cookie", cookie)
      .expect(204);
    expect(
      (res.headers["set-cookie"] as unknown as string[]).every((c) => c.includes("Max-Age=0")),
    ).toBe(true);
  });

  it("auth-server caído: 503 y las cookies no se tocan", async () => {
    const srv = await boot(() => Promise.reject(new Error("red")));
    const res = await request(srv)
      .post("/v1/session/refresh")
      .set("Origin", ORIGIN)
      .set("Cookie", "__Secure-gdn_rt=RT1")
      .expect(503);
    expect(res.headers["set-cookie"]).toBeUndefined();
  });
});
