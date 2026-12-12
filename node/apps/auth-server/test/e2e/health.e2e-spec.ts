import request from "supertest";
import { createTestApp, type TestApp } from "../support/app";
import { bodyOf } from "../support/http";

describe("health (e2e, sin base)", () => {
  let t: TestApp;
  beforeAll(async () => {
    t = await createTestApp();
  });
  afterAll(async () => {
    await t.app.close();
  });
  afterEach(() => {
    t.prisma.databaseDown = false;
  });

  it("GET /health/live responde 200 sin tocar dependencias", async () => {
    t.prisma.databaseDown = true;
    const res = await request(t.app.getHttpServer()).get("/health/live").expect(200);
    expect(res.body).toEqual({ status: "ok" });
  });

  it("GET /health/ready responde 200 con la base arriba y una clave activa", async () => {
    const res = await request(t.app.getHttpServer()).get("/health/ready").expect(200);
    expect(res.body).toEqual({
      status: "ok",
      checks: { database: "up", signingKey: "up", redis: "memory" },
    });
    expect(res.headers["cache-control"]).toBe("no-store");
  });

  it("GET /health/ready responde 503 (fail-closed) con la base caída, sin detalles internos", async () => {
    t.prisma.databaseDown = true;
    const res = await request(t.app.getHttpServer()).get("/health/ready").expect(503);
    const body = bodyOf(res);
    expect(body.status).toBe("unavailable");
    expect(body.checks).toMatchObject({ database: "down" });
    expect(JSON.stringify(res.body)).not.toMatch(/refused|localhost|postgres/i);
  });

  it("las probes no consumen el rate limit", async () => {
    const limited = await createTestApp({ THROTTLE_LIMIT: "2" });
    for (let i = 0; i < 6; i++) {
      await request(limited.app.getHttpServer()).get("/health/live").expect(200);
    }
    await limited.app.close();
  });
});
