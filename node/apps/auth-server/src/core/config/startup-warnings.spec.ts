import { testConfig } from "../../../test/support/test-env";
import { collectStartupWarnings } from "./startup-warnings";

describe("collectStartupWarnings", () => {
  it("avisa de Redis ausente, provider env y CORS vacío", () => {
    const w = collectStartupWarnings(testConfig());
    expect(w.some((x) => x.includes("GUARDIAN_REDIS_URL"))).toBe(true);
    expect(w.some((x) => x.includes("MASTER_KEY_PROVIDER=env"))).toBe(true);
    expect(w.some((x) => x.includes("CORS_ALLOWED_ORIGINS"))).toBe(true);
  });

  it("avisa cuando se apaga la rotación (kill-switch)", () => {
    const w = collectStartupWarnings(testConfig({ SIGNING_ROTATION_ENABLED: "false" }));
    expect(w.some((x) => x.includes("SIGNING_ROTATION_ENABLED"))).toBe(true);
  });

  it("no avisa de Redis si está configurado", () => {
    const w = collectStartupWarnings(testConfig({ GUARDIAN_REDIS_URL: "redis://localhost:6379" }));
    expect(w.some((x) => x.includes("GUARDIAN_REDIS_URL"))).toBe(false);
  });

  it("avisa de las variables legadas en uso", () => {
    const w = collectStartupWarnings(
      testConfig({ GUARDIAN_DATABASE_URL: "", DATABASE_URL: "postgresql://u:p@localhost:5432/db" }),
    );
    expect(w.some((x) => x.includes("DATABASE_URL está deprecada"))).toBe(true);
  });

  it("provider db: avisa de la KEK en variable de entorno y del bootstrap, y no del provider env", () => {
    const w = collectStartupWarnings(
      testConfig({
        MASTER_KEY_PROVIDER: "db",
        GUARDIAN_KEK_V1: "ef".repeat(32),
        GUARDIAN_MASTER_KEY_BOOTSTRAP: "true",
      }),
    );
    expect(w.some((x) => x.includes("GUARDIAN_KEK_V<n>"))).toBe(true);
    expect(w.some((x) => x.includes("GUARDIAN_MASTER_KEY_BOOTSTRAP=true"))).toBe(true);
    expect(w.some((x) => x.includes("MASTER_KEY_PROVIDER=env"))).toBe(false);
  });

  it("avisa si el aviso de vencimiento está configurado sin vencimiento de contraseñas", () => {
    const ignored = collectStartupWarnings(testConfig({ PASSWORD_EXPIRY_WARNING_DAYS: "7" }));
    expect(ignored.some((x) => x.includes("PASSWORD_EXPIRY_WARNING_DAYS"))).toBe(true);
    const ok = collectStartupWarnings(
      testConfig({ PASSWORD_EXPIRY_WARNING_DAYS: "7", PASSWORD_MAX_AGE_DAYS: "90" }),
    );
    expect(ok.some((x) => x.includes("PASSWORD_EXPIRY_WARNING_DAYS"))).toBe(false);
  });
});
