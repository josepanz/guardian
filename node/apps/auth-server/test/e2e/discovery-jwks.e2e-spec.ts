import request from "supertest";
import { SigningKeyRotationScheduler } from "../../src/modules/signing-keys/signing-key-rotation.scheduler";
import { createTestApp, type TestApp } from "../support/app";
import { bodyOf, jwksKeysOf } from "../support/http";

describe("discovery y JWKS (e2e, sin base)", () => {
  let t: TestApp;

  beforeAll(async () => {
    t = await createTestApp({ ISSUER_URL: "https://auth.example.com" });
  });
  afterAll(async () => {
    await t.app.close();
  });

  it("GET /.well-known/openid-configuration anuncia lo implementado", async () => {
    const res = await request(t.app.getHttpServer())
      .get("/.well-known/openid-configuration")
      .expect(200)
      .expect("Content-Type", /application\/json/);
    expect(res.body).toMatchObject({
      issuer: "https://auth.example.com",
      jwks_uri: "https://auth.example.com/.well-known/jwks.json",
      token_endpoint: "https://auth.example.com/oauth2/token",
      response_types_supported: ["code"],
      subject_types_supported: ["public"],
      id_token_signing_alg_values_supported: ["ES256"],
    });
    expect(res.headers["cache-control"]).toBe("public, max-age=300");
    expect(res.headers["access-control-allow-origin"]).toBe("*");
    expect(res.headers["access-control-allow-credentials"]).toBeUndefined();
  });

  it("GET /.well-known/oauth-authorization-server (RFC 8414) con el mismo issuer", async () => {
    const res = await request(t.app.getHttpServer())
      .get("/.well-known/oauth-authorization-server")
      .expect(200);
    const body = bodyOf(res);
    expect(body.issuer).toBe("https://auth.example.com");
    expect(body.jwks_uri).toBe("https://auth.example.com/.well-known/jwks.json");
    expect(body.token_endpoint).toBe("https://auth.example.com/oauth2/token");
    expect(body.code_challenge_methods_supported).toEqual(["S256"]);
    expect(body.device_authorization_endpoint).toBe(
      "https://auth.example.com/oauth2/device_authorization",
    );
    expect(body.grant_types_supported).toContain("urn:ietf:params:oauth:grant-type:device_code");
    expect(body.grant_types_supported).toContain("urn:guardian:grant-type:app-attestation");
  });

  it("GET /.well-known/jwks.json publica la clave activa y nada privado", async () => {
    const res = await request(t.app.getHttpServer()).get("/.well-known/jwks.json").expect(200);
    const keys = jwksKeysOf(res);
    expect(keys).toHaveLength(1);
    const key = keys[0];
    expect(key).toMatchObject({ kty: "EC", crv: "P-256", alg: "ES256", use: "sig" });
    expect(typeof key?.kid).toBe("string");
    for (const priv of ["d", "p", "q", "dp", "dq", "qi"]) expect(key).not.toHaveProperty(priv);
    expect(res.headers["cache-control"]).toBe("public, max-age=300");
  });

  it("tras rotar, la JWKS sigue publicando la retirada mientras quede un token vivo", async () => {
    const before = jwksKeysOf(await request(t.app.getHttpServer()).get("/.well-known/jwks.json"));
    t.clock.advanceSeconds(30 * 86_400);
    const scheduler = t.app.get(SigningKeyRotationScheduler);
    await scheduler.tick(); // pre-publica la siguiente (pending)
    expect(
      jwksKeysOf(await request(t.app.getHttpServer()).get("/.well-known/jwks.json")),
    ).toHaveLength(2);
    t.clock.advanceSeconds(600); // 2 x JWKS_CACHE_SECONDS (300)
    await scheduler.tick(); // activa la pendiente y retira la vieja

    const during = jwksKeysOf(await request(t.app.getHttpServer()).get("/.well-known/jwks.json"));
    expect(during).toHaveLength(2);
    expect(during[1]?.kid).toBe(before[0]?.kid);
    expect(during[0]?.kid).not.toBe(before[0]?.kid);

    t.clock.advanceSeconds(961); // TTL máximo 900 + skew 60
    const after = jwksKeysOf(await request(t.app.getHttpServer()).get("/.well-known/jwks.json"));
    expect(after).toHaveLength(1);
    expect(after[0]?.kid).toBe(during[0]?.kid);
  });

  it("la clave de firma privada nunca sale por ningún endpoint .well-known", async () => {
    for (const path of ["/.well-known/jwks.json", "/.well-known/openid-configuration"]) {
      const res = await request(t.app.getHttpServer()).get(path);
      expect(JSON.stringify(res.body)).not.toContain("gkb1.");
    }
  });
});
