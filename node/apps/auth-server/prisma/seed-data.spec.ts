import {
  API_CLIENT_SEED,
  PLATFORM_PERMISSIONS,
  bffClientSeeds,
  CLIENT_PROFILE_SEEDS,
  DEV_DEFAULT_ADMIN_PASSWORD,
  resolveSeedSettings,
} from "./seed-data";

describe("resolveSeedSettings", () => {
  it("usa la contraseña de desarrollo con warning cuando no hay env", () => {
    const s = resolveSeedSettings({});
    expect(s.adminPassword).toBe(DEV_DEFAULT_ADMIN_PASSWORD);
    expect(s.adminEmail).toBe("admin@example.com");
    expect(s.warnings).toHaveLength(1);
  });

  it("toma la contraseña y el email del entorno sin warnings", () => {
    const s = resolveSeedSettings({
      SEED_ADMIN_PASSWORD: "una-contraseña-larga-123",
      SEED_ADMIN_EMAIL: "root@example.org",
    });
    expect(s).toMatchObject({ adminEmail: "root@example.org", warnings: [] });
  });

  it("en producción exige la contraseña y rechaza el default", () => {
    expect(() => resolveSeedSettings({ NODE_ENV: "production" })).toThrow(/obligatoria/);
    expect(() =>
      resolveSeedSettings({
        NODE_ENV: "production",
        SEED_ADMIN_PASSWORD: DEV_DEFAULT_ADMIN_PASSWORD,
      }),
    ).toThrow(/por defecto/);
  });

  it("aplica el largo NIST (12 a 128) y valida el email", () => {
    expect(() => resolveSeedSettings({ SEED_ADMIN_PASSWORD: "corta" })).toThrow(/12 y 128/);
    expect(() => resolveSeedSettings({ SEED_ADMIN_PASSWORD: "x".repeat(129) })).toThrow(/12 y 128/);
    expect(() => resolveSeedSettings({ SEED_ADMIN_EMAIL: "no-es-email" })).toThrow(
      /SEED_ADMIN_EMAIL/,
    );
  });
});

describe("definiciones del seed", () => {
  it("incluye los 3 perfiles bff, backoffice e integrator con sus restricciones", () => {
    const byName = new Map(CLIENT_PROFILE_SEEDS.map((p) => [p.name, p]));
    expect([...byName.keys()].sort()).toEqual(["backoffice", "bff", "integrator"]);
    expect(byName.get("bff")?.defaultScopes).toEqual(["portal:*"]);
    const back = byName.get("backoffice");
    expect(back).toMatchObject({ requireIp: true, rateLimitPerMinute: 60 });
    expect(back?.allowedAuthModes).toEqual(["signed", "client_credentials"]);
    expect(back?.allowedTokenAuthMethods).toEqual(["private_key_jwt"]);
    expect(byName.get("integrator")).toMatchObject({ requireExpiry: true, maxExpiryDays: 365 });
  });

  it("el api client de ejemplo respeta el tope de su perfil y usa dominios de ejemplo", () => {
    const integrator = CLIENT_PROFILE_SEEDS.find((p) => p.name === API_CLIENT_SEED.profile);
    expect(API_CLIENT_SEED.expiryDays).toBeLessThanOrEqual(integrator?.maxExpiryDays ?? 0);
    for (const m of API_CLIENT_SEED.allowedAuthModes) {
      expect(integrator?.allowedAuthModes).toContain(m);
    }
  });
});

describe("bffClientSeeds", () => {
  it("define la consola y Mi cuenta con callback BFF, audiencias propias y origen exacto", () => {
    const [console_, account] = bffClientSeeds({});
    expect(console_).toMatchObject({
      clientId: "guardian-console",
      redirectUris: ["http://localhost:5175/v1/bff/callback"],
      allowedOrigins: ["http://localhost:5175"],
      audiences: ["http://localhost:3000/v1/admin", "http://localhost:3000/v1/me"],
    });
    expect(account).toMatchObject({
      clientId: "guardian-account",
      redirectUris: ["http://localhost:5174/v1/bff/callback"],
      audiences: ["http://localhost:3000/v1/me"],
    });
  });

  it("deriva todo del entorno (issuer, orígenes y audiencias explícitas)", () => {
    const [console_, account] = bffClientSeeds({
      ISSUER_URL: "https://auth.example.com/",
      ADMIN_CONSOLE_URL: "https://admin.example.com/",
      LOGIN_UI_URL: "https://login.example.com",
      ADMIN_API_AUDIENCE: "https://api.example.com/admin",
    });
    expect(console_?.redirectUris).toEqual(["https://admin.example.com/v1/bff/callback"]);
    expect(console_?.audiences).toEqual([
      "https://api.example.com/admin",
      "https://auth.example.com/v1/me",
    ]);
    expect(account?.allowedOrigins).toEqual(["https://login.example.com"]);
  });

  it("los permisos de plataforma son acciones acotadas, sin comodines", () => {
    expect(
      PLATFORM_PERMISSIONS.every((p) =>
        /:(read|verify|create|update|delete|test|rotate|retire|purge)$/.test(p),
      ),
    ).toBe(true);
  });
});
