// Adapter BFF de Express: `app.use("/v1/session", bff(options))` con cookies, Origin, CSRF y refresh
// contra un auth-server simulado con `fetch` inyectado.
import express from "express";
import request from "supertest";
import { describe, expect, it } from "vitest";
import { KeyRing, b64uEncode, type FetchLike } from "@josepanz/guardian-core";
import { bff } from "./bff.js";

const ORIGIN = "https://app.example.com";
const ring = KeyRing.fromRootHex("55".repeat(32), { 1: "active" });
const ACCESS = `${b64uEncode(Buffer.from("{}"))}.${b64uEncode(Buffer.from(JSON.stringify({ sub: "u1", sid: "s1" })))}.sig`;
const COOKIE = `__Host-gdn_at=${ACCESS}; __Secure-gdn_rt=RT1`;

const auth: FetchLike = (url) =>
  Promise.resolve(
    url.endsWith("/userinfo")
      ? new Response(JSON.stringify({ sub: "u1" }))
      : url.endsWith("/oauth2/token")
        ? new Response(
            JSON.stringify({ access_token: "AT2", expires_in: 60, refresh_token: "RT2" }),
          )
        : new Response("{}"),
  );

const appWith = (fetch: FetchLike) =>
  express().use(
    "/v1/session",
    bff({
      authServerUrl: "https://auth.example.com",
      clientAuth: { authorization: "Basic Yg==" },
      allowedOrigins: [ORIGIN],
      csrf: { ring, version: 1 },
      fetch,
    }),
  );

describe("bff() de Express", () => {
  it("GET /v1/session, /csrf y logout con CSRF", async () => {
    const app = appWith(auth);
    const s = await request(app).get("/v1/session").set("Cookie", COOKIE).expect(200);
    expect(s.body).toMatchObject({ subject: "u1", permissions: [] });
    await request(app).get("/v1/session").expect(401);
    const csrf = (await request(app).get("/v1/session/csrf").set("Cookie", COOKIE).expect(200))
      .body as {
      csrfToken: string;
    };
    await request(app)
      .post("/v1/session/logout")
      .set("Origin", ORIGIN)
      .set("Cookie", COOKIE)
      .expect(403);
    const out = await request(app)
      .post("/v1/session/logout")
      .set("Origin", ORIGIN)
      .set("X-CSRF-Token", csrf.csrfToken)
      .set("Cookie", COOKIE)
      .expect(204);
    expect((out.headers["set-cookie"] as unknown as string[]).length).toBe(2);
  });

  it("refresh rota las cookies; Origin ajeno 403; rutas desconocidas 404; auth caído 503", async () => {
    const app = appWith(auth);
    const r = await request(app)
      .post("/v1/session/refresh")
      .set("Origin", ORIGIN)
      .set("Cookie", COOKIE)
      .expect(204);
    const set = r.headers["set-cookie"] as unknown as string[];
    expect(set[0]).toContain("__Host-gdn_at=AT2");
    expect(set[1]).toContain("__Secure-gdn_rt=RT2; Path=/v1/session");
    await request(app)
      .post("/v1/session/refresh")
      .set("Origin", "https://evil.example.com")
      .set("Cookie", COOKIE)
      .expect(403);
    await request(app).get("/v1/session/nada").expect(404);
    const down = appWith(() => Promise.reject(new Error("red")));
    await request(down)
      .post("/v1/session/refresh")
      .set("Origin", ORIGIN)
      .set("Cookie", COOKIE)
      .expect(503);
  });
});
