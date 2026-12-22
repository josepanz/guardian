// Modo un solo servicio (oleada 18d): el auth-server sirve login-ui y admin-console en el mismo origen
// con la CSP como cabecera, caché inmutable para assets y SPA fallback que NO pisa la API.
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import request from "supertest";
import { createTestApp, type TestApp } from "../support/app";
import { ADMIN_HTML, LOGIN_HTML, makeUiDir } from "../support/ui-fixture";
import { LOGIN_UI_ROUTES, RESERVED_PREFIXES } from "../../src/bootstrap/static-ui";

const fixture = makeUiDir();

describe("modo standalone: SERVE_UI=true (e2e, sin base)", () => {
  let t: TestApp;
  beforeAll(async () => {
    t = await createTestApp({
      SERVE_UI: "true",
      UI_STATIC_DIR: fixture.dir,
      GUARDIAN_CSP_FONT_ORIGINS: "https://fonts.example.com",
      GUARDIAN_CSP_STYLE_ORIGINS: "https://fonts.example.com",
    });
  });
  afterAll(async () => {
    await t.app.close();
    fixture.cleanup();
  });
  const http = (): ReturnType<typeof request> => request(t.app.getHttpServer());

  it("la raíz y las rutas de admin devuelven el index de admin con CSP sin inline y frames 'none'", async () => {
    for (const path of ["/", "/users", "/captcha/abc/config", "/ruta-desconocida"]) {
      const res = await http().get(path).expect(200);
      expect(res.text).toBe(ADMIN_HTML);
      expect(res.headers["cache-control"]).toBe("no-cache");
      const csp = String(res.headers["content-security-policy"]);
      expect(csp).toContain("script-src 'self'");
      expect(csp).toContain("frame-src 'none'");
      expect(csp).toContain("style-src 'self' https://fonts.example.com");
      expect(csp).toContain("font-src 'self' https://fonts.example.com");
      expect(csp).toContain("frame-ancestors 'none'");
      expect(csp).not.toMatch(/unsafe-inline|unsafe-eval/);
      expect(res.headers["x-content-type-options"]).toBe("nosniff");
      expect(res.headers["referrer-policy"]).toBe("no-referrer");
      expect(res.headers["cross-origin-opener-policy"]).toBe("same-origin");
      expect(res.headers["cross-origin-embedder-policy"]).toBe("credentialless");
      expect(res.headers["permissions-policy"]).toBe("camera=(), microphone=(), geolocation=()");
    }
  });

  it("cada pantalla de login-ui devuelve su index, con frame-src 'self' (widget del captcha)", async () => {
    for (const path of LOGIN_UI_ROUTES) {
      const res = await http().get(`${path}?interaction_id=x`).expect(200);
      expect(res.text).toBe(LOGIN_HTML);
      expect(String(res.headers["content-security-policy"])).toContain("frame-src 'self'");
    }
    await http().get("/login/").expect(200); // barra final tolerada, como en el router de la UI
  });

  it("assets con hash: cache inmutable, tipo correcto y ETag con 304", async () => {
    const res = await http().get("/assets/admin-cd34.js").expect(200);
    expect(res.headers["cache-control"]).toBe("public, max-age=31536000, immutable");
    expect(res.headers["content-type"]).toMatch(/text\/javascript/);
    expect(String(res.headers["content-security-policy"])).not.toMatch(/unsafe-/);
    const etag = String(res.headers.etag);
    await http().get("/assets/admin-cd34.js").set("If-None-Match", etag).expect(304);
    const css = await http().get("/assets/login-ab12.css").expect(200);
    expect(css.headers["content-type"]).toMatch(/text\/css/);
  });

  it("comprime en gzip los assets de texto cuando el cliente lo acepta", async () => {
    const res = await http()
      .get("/assets/admin-cd34.js")
      .set("Accept-Encoding", "gzip")
      .buffer(true)
      .expect(200);
    expect(res.headers["content-encoding"]).toBe("gzip");
    expect(res.headers.vary).toContain("Accept-Encoding");
  });

  it("el tema: custom.css sin caché y /theme/config.json con los orígenes de estilos", async () => {
    const css = await http().get("/theme/custom.css").expect(200);
    expect(css.headers["cache-control"]).toBe("no-cache");
    const cfg = await http().get("/theme/config.json").expect(200);
    expect(cfg.body).toEqual({ fontOrigins: ["https://fonts.example.com"] });
  });

  it("HEAD responde cabeceras sin cuerpo", async () => {
    const res = await http().head("/login").expect(200);
    expect(res.text).toBeUndefined();
    expect(res.headers["content-type"]).toMatch(/text\/html/);
  });

  it("NO pisa la API: discovery, JWKS, health y rutas de OAuth conservan su respuesta", async () => {
    const disc = await http().get("/.well-known/openid-configuration").expect(200);
    expect(disc.body).toHaveProperty("issuer");
    expect(disc.headers["cache-control"]).not.toBe("no-cache");
    await http().get("/.well-known/jwks.json").expect(200);
    await http().get("/health/live").expect(200, { status: "ok" });
    // Una ruta de la API inexistente sigue siendo 404 JSON de Nest, no el index de la SPA.
    for (const path of ["/v1/no-existe", "/oauth2/no-existe", "/captcha/v1/no-existe"]) {
      const res = await http().get(path);
      expect(res.status).toBeGreaterThanOrEqual(400);
      expect(res.text).not.toContain('<div id="root">');
    }
    // Un archivo faltante (con extensión) tampoco cae en el fallback.
    const missing = await http().get("/assets/no-existe.js");
    expect(missing.status).toBe(404);
    expect(missing.text).not.toContain('<div id="root">');
  });

  it("no sirve nada fuera del directorio ni con métodos que no son GET/HEAD", async () => {
    const trav = await http().get("/assets/..%2f..%2fadmin%2findex.html");
    expect(trav.text).not.toContain("<title>admin</title>");
    const post = await http().post("/login").send({});
    expect(post.text).not.toContain('<div id="root">');
  });

  it("la API conserva su no-store (el de las UIs es solo de los estáticos)", async () => {
    const res = await http().get("/health/live").expect(200);
    expect(res.headers["cache-control"]).toBe("no-store");
  });
});

describe("modo standalone: apagado por defecto (e2e, sin base)", () => {
  let t: TestApp;
  beforeAll(async () => {
    t = await createTestApp({ UI_STATIC_DIR: fixture.dir });
  });
  afterAll(async () => {
    await t.app.close();
  });

  it("sin SERVE_UI no sirve ninguna pantalla ni asset (aunque exista el directorio)", async () => {
    for (const path of ["/", "/login", "/assets/admin-cd34.js", "/theme/config.json"]) {
      const res = await request(t.app.getHttpServer()).get(path);
      expect(res.status).toBe(404);
      expect(res.text).not.toContain('<div id="root">');
    }
  });
});

describe("modo standalone: coherencia con el código", () => {
  it("LOGIN_UI_ROUTES coincide con la tabla de rutas de login-ui", () => {
    const src = readFileSync(join(__dirname, "../../../login-ui/src/router.ts"), "utf8");
    const table = src.slice(
      src.indexOf("const ROUTES"),
      src.indexOf("export function resolveRoute"),
    );
    const paths = [...table.matchAll(/^\s*"(\/[^"]*)":/gm)]
      .map((m) => m[1] ?? "")
      .filter((p) => p !== "/");
    expect([...LOGIN_UI_ROUTES].sort()).toEqual(paths.sort());
  });

  it("RESERVED_PREFIXES cubre el prefijo de cada controlador del servidor", () => {
    const apiDir = join(__dirname, "../../src/api");
    const prefixes = new Set<string>();
    const scan = (dir: string): void => {
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        const full = join(dir, entry.name);
        if (entry.isDirectory()) scan(full);
        else if (entry.name.endsWith(".controller.ts")) {
          for (const m of readFileSync(full, "utf8").matchAll(/@Controller\(\s*"([^"]*)"/g)) {
            prefixes.add(`/${m[1] ?? ""}`);
          }
        }
      }
    };
    scan(apiDir);
    expect(prefixes.size).toBeGreaterThan(10);
    for (const prefix of prefixes) {
      const covered = RESERVED_PREFIXES.some((r) => prefix === r || prefix.startsWith(`${r}/`));
      expect({ prefix, covered }).toEqual({ prefix, covered: true });
    }
  });

  it("ninguna ruta de pantalla de login-ui choca con un prefijo de la API", () => {
    for (const route of LOGIN_UI_ROUTES) {
      expect(RESERVED_PREFIXES.some((r) => route === r || route.startsWith(`${r}/`))).toBe(false);
    }
  });
});
