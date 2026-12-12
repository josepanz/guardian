// La app completa con PostgreSQL y Redis REALES: /health/ready exige base, clave de firma activa (la
// genera el arranque) y Redis arriba; el almacén de rate limit queda compartido (no memoria por pod).
import request from "supertest";
import { createTestApp, REAL_DB, type TestApp } from "../support/app";

describe.skipIf(!REAL_DB)("arranque contra servicios reales", () => {
  let t: TestApp;
  beforeAll(async () => {
    t = await createTestApp({ THROTTLE_LIMIT: "100000" });
  });
  afterAll(async () => {
    await t.app.close();
  });

  it("ready: database, signingKey y redis en up", async () => {
    const res = await request(t.app.getHttpServer()).get("/health/ready").expect(200);
    expect(res.body).toMatchObject({
      status: "ok",
      checks: { database: "up", signingKey: "up", redis: "up" },
    });
  });

  it("publica el JWKS con la clave de firma persistida en la base", async () => {
    const res = await request(t.app.getHttpServer()).get("/.well-known/jwks.json").expect(200);
    const keys = (res.body as { keys: unknown[] }).keys;
    expect(keys.length).toBeGreaterThan(0);
  });
});
