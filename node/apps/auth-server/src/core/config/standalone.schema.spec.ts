import { collectStartupWarnings } from "./startup-warnings";
import { ConfigError, parseEnv } from "./env.schema";

const BASE = {
  NODE_ENV: "test",
  GUARDIAN_DATABASE_URL: "postgresql://test:test@localhost:5432/test",
  GUARDIAN_ROOT_V1: "11".repeat(32),
};

describe("despliegue en un solo servicio: configuración", () => {
  it("todo apagado por defecto (el despliegue de 4 imágenes no cambia)", () => {
    const c = parseEnv(BASE);
    expect(c.ui).toEqual({
      enabled: false,
      dir: "/app/ui",
      fontOrigins: [],
      styleOrigins: [],
      imgOrigins: [],
    });
    expect(c.startup).toMatchObject({ migrateOnStart: false, seedOnStart: false });
    expect(c.startup.migrateTimeoutSeconds).toBe(300);
    expect(collectStartupWarnings(c).filter((w) => /SERVE_UI|MIGRATE|SEED/.test(w))).toEqual([]);
  });

  it("acepta SERVE_UI, MIGRATE_ON_START y SEED_ON_START con sus opciones", () => {
    const c = parseEnv({
      ...BASE,
      SERVE_UI: "true",
      UI_STATIC_DIR: "/srv/ui",
      GUARDIAN_CSP_FONT_ORIGINS: "https://fonts.example.com https://cdn.example.org:8443",
      MIGRATE_ON_START: "true",
      MIGRATE_DATABASE_URL: "postgresql://u:p@direct.example.com:5432/db",
      MIGRATE_TIMEOUT_SECONDS: "120",
      SEED_ON_START: "true",
    });
    expect(c.ui.enabled).toBe(true);
    expect(c.ui.dir).toBe("/srv/ui");
    expect(c.ui.fontOrigins).toEqual(["https://fonts.example.com", "https://cdn.example.org:8443"]);
    expect(c.startup.migrateOnStart).toBe(true);
    expect(c.startup.migrateDatabaseUrl).toBe("postgresql://u:p@direct.example.com:5432/db");
    expect(c.startup.migrateTimeoutSeconds).toBe(120);
    expect(c.startup.seedOnStart).toBe(true);
  });

  it.each([
    ["GUARDIAN_CSP_FONT_ORIGINS", "http://insecure.example.com"],
    ["GUARDIAN_CSP_STYLE_ORIGINS", "https://*.example.com"],
    ["GUARDIAN_CSP_IMG_ORIGINS", "https://host.example.com/path"],
    ["GUARDIAN_CSP_IMG_ORIGINS", "data:"],
    ["GUARDIAN_CSP_FONT_ORIGINS", "https://a.example.com; script-src *"],
  ])("rechaza orígenes de CSP inválidos (%s)", (name, value) => {
    expect(() => parseEnv({ ...BASE, [name]: value })).toThrow(ConfigError);
    expect(() => parseEnv({ ...BASE, [name]: value })).toThrow(new RegExp(name));
  });

  it("rechaza más de 20 orígenes de CSP", () => {
    const many = Array.from({ length: 21 }, (_, i) => `https://h${String(i)}.example.com`).join(
      " ",
    );
    expect(() => parseEnv({ ...BASE, GUARDIAN_CSP_FONT_ORIGINS: many })).toThrow(/hasta 20/);
  });

  it("valida los límites de MIGRATE_TIMEOUT_SECONDS y la URL directa", () => {
    expect(() => parseEnv({ ...BASE, MIGRATE_TIMEOUT_SECONDS: "5" })).toThrow(ConfigError);
    expect(() => parseEnv({ ...BASE, MIGRATE_DATABASE_URL: "mysql://x" })).toThrow(ConfigError);
    expect(() => parseEnv({ ...BASE, MIGRATE_ON_START: "quizas" })).toThrow(ConfigError);
  });

  it("avisa si las UIs servidas no comparten origen con el issuer y de las tareas de arranque", () => {
    const warnings = collectStartupWarnings(
      parseEnv({
        ...BASE,
        SERVE_UI: "true",
        ISSUER_URL: "https://auth.example.com",
        LOGIN_UI_URL: "https://login.example.com",
        MIGRATE_ON_START: "true",
        SEED_ON_START: "true",
      }),
    );
    expect(warnings.some((w) => w.includes("mismo origen"))).toBe(true);
    expect(warnings.some((w) => w.startsWith("MIGRATE_ON_START=true"))).toBe(true);
    expect(warnings.some((w) => w.startsWith("SEED_ON_START=true"))).toBe(true);
    const ok = collectStartupWarnings(
      parseEnv({
        ...BASE,
        SERVE_UI: "true",
        ISSUER_URL: "https://auth.example.com",
        LOGIN_UI_URL: "https://auth.example.com",
        ADMIN_CONSOLE_URL: "https://auth.example.com",
      }),
    );
    expect(ok.some((w) => w.includes("mismo origen"))).toBe(false);
  });
});
