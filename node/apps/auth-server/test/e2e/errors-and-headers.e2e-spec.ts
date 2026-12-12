import { Controller, Get, HttpException } from "@nestjs/common";
import request from "supertest";
import { Public } from "../../src/common/decorators/public.decorator";
import { createTestApp, type TestApp } from "../support/app";
import { bodyOf } from "../support/http";

const SECRET = "postgres://admin:hunter2@db.internal:5432/prod SELECT * FROM user";

@Public()
@Controller("boom")
class BoomController {
  @Get("internal")
  internal(): never {
    throw new Error(SECRET);
  }

  @Get("idp")
  idp(): never {
    throw new HttpException(`el IdP respondió: ${SECRET}`, 502);
  }

  @Get("forbidden")
  forbidden(): never {
    throw new HttpException(`falta el permiso ${SECRET}`, 403);
  }
}

describe("filtro de errores, headers y CORS (e2e, sin base)", () => {
  let t: TestApp;
  const logged: string[] = [];

  beforeAll(async () => {
    t = await createTestApp(
      { CORS_ALLOWED_ORIGINS: "https://app.example.com", BODY_LIMIT_BYTES: "1024" },
      [BoomController],
    );
    // El módulo de testing instala su propio logger: se captura después de crearlo.
    const capture = (m: unknown): void => void logged.push(String(m));
    t.app.useLogger({ log: capture, warn: capture, error: capture });
  });
  afterAll(async () => {
    await t.app.close();
  });

  it("una excepción interna responde 500 genérico, sin stack ni mensaje, y con traceId", async () => {
    const res = await request(t.app.getHttpServer()).get("/boom/internal").expect(500);
    expect(res.headers["content-type"]).toMatch(/application\/problem\+json/);
    expect(res.body).toMatchObject({ type: "about:blank", status: 500, title: "Error interno" });
    expect(bodyOf(res).traceId).toMatch(/^[0-9a-f]{32}$/);
    expect(res.headers["x-trace-id"]).toBe(bodyOf(res).traceId);
    const text = JSON.stringify(res.body) + JSON.stringify(res.headers) + res.text;
    expect(text).not.toMatch(/hunter2|postgres|SELECT|at \w+\.|node_modules/);
  });

  it("el error de un IdP externo (502) nunca se reenvía: 500 genérico", async () => {
    const res = await request(t.app.getHttpServer()).get("/boom/idp").expect(500);
    expect(res.text).not.toContain("hunter2");
    expect(res.text).not.toContain("IdP");
  });

  it("un 403 conserva el estado pero no el mensaje original", async () => {
    const res = await request(t.app.getHttpServer()).get("/boom/forbidden").expect(403);
    expect(bodyOf(res).title).toBe("Acceso denegado");
    expect(res.text).not.toContain("hunter2");
  });

  it("una ruta inexistente responde 404 genérico en problem+json", async () => {
    const res = await request(t.app.getHttpServer()).get("/no-existe").expect(404);
    expect(res.headers["content-type"]).toMatch(/problem\+json/);
    expect(res.body).toMatchObject({ status: 404, title: "No encontrado" });
  });

  it("las rutas /oauth2/* responden en formato OAuth (error / error_description)", async () => {
    const res = await request(t.app.getHttpServer()).get("/oauth2/token").expect(404);
    expect(res.body).toHaveProperty("error");
    expect(res.body).toHaveProperty("error_description", "Error");
    expect(res.body).not.toHaveProperty("traceId");
  });

  it("un body por encima del límite responde 413 genérico", async () => {
    const res = await request(t.app.getHttpServer())
      .post("/no-existe")
      .send({ x: "a".repeat(4096) })
      .expect(413);
    expect(bodyOf(res).title).toBe("Cuerpo demasiado grande");
  });

  it("un JSON malformado responde 400 genérico, sin reflejar la entrada", async () => {
    const res = await request(t.app.getHttpServer())
      .post("/no-existe")
      .set("Content-Type", "application/json")
      .send('{"a": SECRETO-REFLEJADO')
      .expect(400);
    expect(res.text).not.toContain("SECRETO-REFLEJADO");
  });

  it("los logs no contienen el detalle interno de la excepción", () => {
    expect(logged.length).toBeGreaterThan(0);
    expect(logged.join("\n")).not.toMatch(/hunter2|postgres:\/\/|SELECT/);
  });

  it("helmet: CSP estricta, sin x-powered-by y no-store por defecto", async () => {
    const res = await request(t.app.getHttpServer()).get("/health/live");
    expect(res.headers["content-security-policy"]).toBe(
      "default-src 'none';base-uri 'none';form-action 'none';frame-ancestors 'none'",
    );
    expect(res.headers["x-powered-by"]).toBeUndefined();
    expect(res.headers["x-content-type-options"]).toBe("nosniff");
    expect(res.headers["referrer-policy"]).toBe("no-referrer");
    expect(res.headers["cache-control"]).toBe("no-store");
    expect(res.headers["strict-transport-security"]).toBeUndefined(); // solo en producción
  });

  it("CORS: refleja solo orígenes de la allowlist y nunca un origen arbitrario", async () => {
    const ok = await request(t.app.getHttpServer())
      .get("/health/live")
      .set("Origin", "https://app.example.com");
    expect(ok.headers["access-control-allow-origin"]).toBe("https://app.example.com");
    expect(ok.headers["access-control-allow-credentials"]).toBe("true");
    expect(ok.headers.vary).toMatch(/Origin/);

    for (const origin of ["https://evil.example.org", "null"]) {
      const bad = await request(t.app.getHttpServer()).get("/health/live").set("Origin", origin);
      expect(bad.headers["access-control-allow-origin"]).toBeUndefined();
      expect(bad.headers["access-control-allow-credentials"]).toBeUndefined();
    }
  });

  it("el preflight de un origen no permitido responde 403", async () => {
    await request(t.app.getHttpServer())
      .options("/health/live")
      .set("Origin", "https://evil.example.org")
      .set("Access-Control-Request-Method", "POST")
      .expect(403);
  });
});

describe("throttling global (e2e)", () => {
  it("responde 429 genérico con Retry-After al pasar el límite", async () => {
    const t = await createTestApp({ THROTTLE_LIMIT: "3", THROTTLE_TTL_SECONDS: "60" });
    for (let i = 0; i < 3; i++) {
      await request(t.app.getHttpServer()).get("/.well-known/jwks.json").expect(200);
    }
    const res = await request(t.app.getHttpServer()).get("/.well-known/jwks.json").expect(429);
    expect(res.headers["retry-after"]).toBeDefined();
    expect(res.body).toMatchObject({ status: 429, title: "Demasiadas solicitudes" });
    await t.app.close();
  });
});

describe("HSTS en producción", () => {
  it("se activa solo con NODE_ENV=production", async () => {
    const t = await createTestApp({
      NODE_ENV: "production",
      ISSUER_URL: "https://auth.example.com",
      LOGIN_UI_URL: "https://auth.example.com",
      MASTER_KEY_ALLOW_ENV_IN_PRODUCTION: "true",
      // En producción la cadena de notificaciones no puede quedar vacía.
      SMTP_HOST: "smtp.example.com",
      NOTIFY_EMAIL_FROM: "no-reply@example.com",
      AWS_SNS_REGION: "us-east-1",
    });
    const res = await request(t.app.getHttpServer()).get("/health/live");
    expect(res.headers["strict-transport-security"]).toContain("max-age=63072000");
    await t.app.close();
  });
});
