import { testConfig } from "../../../test/support/test-env";
import { collectStartupWarnings } from "./startup-warnings";

describe("collectStartupWarnings", () => {
  it("avisa de Redis ausente, provider env y CORS vacío", () => {
    const w = collectStartupWarnings(testConfig());
    expect(w.some((x) => x.includes("REDIS_URL"))).toBe(true);
    expect(w.some((x) => x.includes("MASTER_KEY_PROVIDER=env"))).toBe(true);
    expect(w.some((x) => x.includes("CORS_ALLOWED_ORIGINS"))).toBe(true);
  });

  it("avisa cuando se apaga la rotación (kill-switch)", () => {
    const w = collectStartupWarnings(testConfig({ SIGNING_ROTATION_ENABLED: "false" }));
    expect(w.some((x) => x.includes("SIGNING_ROTATION_ENABLED"))).toBe(true);
  });

  it("no avisa de Redis si está configurado", () => {
    const w = collectStartupWarnings(testConfig({ REDIS_URL: "redis://localhost:6379" }));
    expect(w.some((x) => x.includes("REDIS_URL"))).toBe(false);
  });
});
