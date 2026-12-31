import { readFileSync } from "node:fs";
import { join } from "node:path";
import { ConfigError, KNOWN_ENV_VARS, parseEnv } from "./env.schema";

const BASE = {
  GUARDIAN_DATABASE_URL: "postgresql://u:p@localhost:5432/db",
  GUARDIAN_ROOT_V1: "ab".repeat(32),
};

describe("parseEnv", () => {
  it("aplica defaults seguros con el mínimo de variables", () => {
    const c = parseEnv(BASE);
    expect(c.nodeEnv).toBe("development");
    expect(c.signing.alg).toBe("ES256");
    expect(c.signing.rotationEnabled).toBe(true);
    expect(c.redisUrl).toBeUndefined();
    expect(c.http.corsAllowedOrigins).toEqual([]);
    expect(c.http.trustedProxies).toEqual([]);
    expect(c.issuer).toBe("http://localhost:3000");
    expect(c.telemetry.enabled).toBe(false);
  });

  it("acepta DATABASE_URL y REDIS_URL como fallback deprecado", () => {
    const c = parseEnv({
      GUARDIAN_ROOT_V1: BASE.GUARDIAN_ROOT_V1,
      DATABASE_URL: "postgresql://legacy:p@localhost:5432/legacy",
      REDIS_URL: "redis://legacy:6379",
    });
    expect(c.databaseUrl).toBe("postgresql://legacy:p@localhost:5432/legacy");
    expect(c.redisUrl).toBe("redis://legacy:6379");
    expect(c.deprecatedEnvVars).toEqual(["DATABASE_URL", "REDIS_URL"]);
  });

  it("la variable con prefijo gana sobre la legada y no emite deprecación", () => {
    const c = parseEnv({
      ...BASE,
      DATABASE_URL: "postgresql://legacy:p@localhost:5432/legacy",
      GUARDIAN_REDIS_URL: "redis://own:6379",
      REDIS_URL: "redis://legacy:6379",
    });
    expect(c.databaseUrl).toBe(BASE.GUARDIAN_DATABASE_URL);
    expect(c.redisUrl).toBe("redis://own:6379");
    expect(c.deprecatedEnvVars).toEqual([]);
  });

  it("una legada vacía no cuenta como definida", () => {
    expect(() => parseEnv({ GUARDIAN_ROOT_V1: BASE.GUARDIAN_ROOT_V1, DATABASE_URL: "" })).toThrow(
      ConfigError,
    );
  });

  it("exige GUARDIAN_DATABASE_URL", () => {
    expect(() => parseEnv({ GUARDIAN_ROOT_V1: BASE.GUARDIAN_ROOT_V1 })).toThrow(ConfigError);
  });

  it("exige al menos una master key con el provider env", () => {
    expect(() => parseEnv({ GUARDIAN_DATABASE_URL: BASE.GUARDIAN_DATABASE_URL })).toThrow(
      /GUARDIAN_ROOT_V/,
    );
  });

  it("rechaza una master key corta", () => {
    expect(() => parseEnv({ ...BASE, GUARDIAN_ROOT_V1: "abcd" })).toThrow(ConfigError);
  });

  it("no incluye los valores en el mensaje de error", () => {
    const secret = "zz-valor-secreto";
    try {
      parseEnv({ ...BASE, GUARDIAN_ROOT_V2: secret, PORT: secret });
      throw new Error("debía fallar");
    } catch (e) {
      expect(e).toBeInstanceOf(ConfigError);
      expect((e as Error).message).not.toContain(secret);
    }
  });

  it("recoge las versiones de ROOT y los estados", () => {
    const c = parseEnv({
      ...BASE,
      GUARDIAN_ROOT_V2: "cd".repeat(32),
      GUARDIAN_ROOT_STATES: "1:verify-only,2:active",
    });
    expect(Object.keys(c.masterKey.env).sort()).toEqual([
      "GUARDIAN_ROOT_STATES",
      "GUARDIAN_ROOT_V1",
      "GUARDIAN_ROOT_V2",
    ]);
    expect(c.masterKey.states).toBe("1:verify-only,2:active");
  });

  it("en producción exige ISSUER_URL https y prohíbe el provider env", () => {
    expect(() => parseEnv({ ...BASE, NODE_ENV: "production" })).toThrow(/ISSUER_URL/);
    expect(() =>
      parseEnv({ ...BASE, NODE_ENV: "production", ISSUER_URL: "http://auth.example.com" }),
    ).toThrow(/https/);
    expect(() =>
      parseEnv({ ...BASE, NODE_ENV: "production", ISSUER_URL: "https://auth.example.com" }),
    ).toThrow(/MASTER_KEY_PROVIDER=env/);
  });

  it("permite env en producción solo con el kill-switch explícito", () => {
    const c = parseEnv({
      ...BASE,
      NODE_ENV: "production",
      ISSUER_URL: "https://auth.example.com/",
      LOGIN_UI_URL: "https://auth.example.com",
      MASTER_KEY_ALLOW_ENV_IN_PRODUCTION: "true",
    });
    expect(c.issuer).toBe("https://auth.example.com");
    expect(c.http.hsts).toBe(true);
  });

  it("valida el provider file", () => {
    const base = { GUARDIAN_DATABASE_URL: BASE.GUARDIAN_DATABASE_URL, MASTER_KEY_PROVIDER: "file" };
    expect(() => parseEnv(base)).toThrow(/MASTER_KEY_FILES/);
    expect(() => parseEnv({ ...base, MASTER_KEY_FILES: "basura" })).toThrow(/MASTER_KEY_FILES/);
    const c = parseEnv({ ...base, MASTER_KEY_FILES: "1:/run/secrets/a,2:/run/secrets/b" });
    expect(c.masterKey.files).toEqual({ 1: "/run/secrets/a", 2: "/run/secrets/b" });
  });

  it("valida la allowlist CORS y los proxies de confianza", () => {
    expect(() => parseEnv({ ...BASE, CORS_ALLOWED_ORIGINS: "*" })).toThrow(/CORS/);
    expect(() =>
      parseEnv({ ...BASE, CORS_ALLOWED_ORIGINS: "https://app.example.com/ruta" }),
    ).toThrow(/CORS/);
    expect(() => parseEnv({ ...BASE, TRUSTED_PROXIES: "10.0.0.0/99" })).toThrow(/TRUSTED_PROXIES/);
    const c = parseEnv({
      ...BASE,
      CORS_ALLOWED_ORIGINS: "https://app.example.com, https://admin.example.com:8443",
      TRUSTED_PROXIES: "10.0.0.0/8,::1",
    });
    expect(c.http.corsAllowedOrigins).toEqual([
      "https://app.example.com",
      "https://admin.example.com:8443",
    ]);
    expect(c.http.trustedProxies).toEqual(["10.0.0.0/8", "::1"]);
  });

  it("TRUSTED_PROXIES acepta la palabra cloudflare y la expande a sus rangos, sin duplicar", () => {
    const c = parseEnv({ ...BASE, TRUSTED_PROXIES: "10.0.0.0/8, Cloudflare, 173.245.48.0/20" });
    expect(c.http.trustedProxies[0]).toBe("10.0.0.0/8");
    expect(c.http.trustedProxies).toContain("173.245.48.0/20");
    expect(c.http.trustedProxies).toContain("2606:4700::/32");
    expect(c.http.trustedProxies).not.toContain("Cloudflare");
    expect(c.http.trustedProxies.filter((x) => x === "173.245.48.0/20")).toHaveLength(1);
  });

  it("acota los rangos de TTL y rotación", () => {
    expect(() => parseEnv({ ...BASE, ACCESS_TOKEN_MAX_TTL_SECONDS: "10" })).toThrow(ConfigError);
    expect(() => parseEnv({ ...BASE, SIGNING_KEY_ROTATION_DAYS: "0" })).toThrow(ConfigError);
    expect(() => parseEnv({ ...BASE, SIGNING_ALG: "HS256" })).toThrow(ConfigError);
    expect(parseEnv({ ...BASE, SIGNING_ALG: "RS256" }).signing.alg).toBe("RS256");
  });

  it("OTEL_ENABLED exige endpoint", () => {
    expect(() => parseEnv({ ...BASE, OTEL_ENABLED: "true" })).toThrow(/OTEL/);
    const c = parseEnv({
      ...BASE,
      OTEL_ENABLED: "true",
      OTEL_EXPORTER_OTLP_ENDPOINT: "http://collector.example.com:4318",
    });
    expect(c.telemetry.enabled).toBe(true);
  });

  it("trata GUARDIAN_REDIS_URL vacía como no configurada", () => {
    expect(parseEnv({ ...BASE, GUARDIAN_REDIS_URL: "" }).redisUrl).toBeUndefined();
    expect(parseEnv({ ...BASE, GUARDIAN_REDIS_URL: "redis://localhost:6379" }).redisUrl).toBe(
      "redis://localhost:6379",
    );
  });
});

describe("provider de master key `db`", () => {
  const DB = {
    GUARDIAN_DATABASE_URL: "postgresql://u:p@localhost:5432/db",
    MASTER_KEY_PROVIDER: "db",
  };
  const KEK = "cd".repeat(32);

  it("acepta la KEK por variable o por archivo y aplica defaults seguros", () => {
    const c = parseEnv({ ...DB, GUARDIAN_KEK_V1: KEK });
    expect(c.masterKey.provider).toBe("db");
    expect(c.masterKey.bootstrap).toBe(false);
    expect(c.masterKey.reloadSeconds).toBe(30);
    expect(c.masterKey.kek.env).toEqual({ GUARDIAN_KEK_V1: KEK });
    expect(
      parseEnv({ ...DB, GUARDIAN_KEK_FILES: "1:/run/secrets/kek_v1" }).masterKey.kek.files,
    ).toEqual({
      1: "/run/secrets/kek_v1",
    });
    expect(
      parseEnv({ ...DB, GUARDIAN_KEK_V1: KEK, GUARDIAN_MASTER_KEY_BOOTSTRAP: "true" }).masterKey
        .bootstrap,
    ).toBe(true);
  });

  it("no exige GUARDIAN_ROOT_V<n> (las ROOT viven en la base)", () => {
    expect(() => parseEnv({ ...DB, GUARDIAN_KEK_V1: KEK })).not.toThrow();
  });

  it("falla cerrado sin KEK, con KEK mal formada o con archivos mal formados", () => {
    expect(() => parseEnv(DB)).toThrow(/GUARDIAN_KEK_FILES o GUARDIAN_KEK_V<n>/);
    expect(() => parseEnv({ ...DB, GUARDIAN_KEK_V1: "corta" })).toThrow(ConfigError);
    expect(() => parseEnv({ ...DB, GUARDIAN_KEK_FILES: "sin-version" })).toThrow(
      /GUARDIAN_KEK_FILES: formato esperado/,
    );
  });

  it("la KEK en variable de entorno no se permite en producción salvo kill-switch", () => {
    const prod = {
      ...DB,
      NODE_ENV: "production",
      ISSUER_URL: "https://auth.example.com",
      LOGIN_UI_URL: "https://login.example.com",
      ADMIN_CONSOLE_URL: "https://console.example.com",
      GUARDIAN_KEK_V1: KEK,
    };
    expect(() => parseEnv(prod)).toThrow(/GUARDIAN_KEK_V<n> no se permite en producción/);
    expect(() => parseEnv({ ...prod, MASTER_KEY_ALLOW_ENV_IN_PRODUCTION: "true" })).not.toThrow(
      /GUARDIAN_KEK_V/,
    );
    const noEnvKek: Record<string, string> = { ...prod };
    delete noEnvKek.GUARDIAN_KEK_V1;
    expect(() =>
      parseEnv({ ...noEnvKek, GUARDIAN_KEK_FILES: "1:/run/secrets/kek_v1" }),
    ).not.toThrow();
  });
});

describe(".env.template", () => {
  const template = readFileSync(join(__dirname, "../../../.env.template"), "utf8");
  const documented = new Set(
    [...template.matchAll(/^#?\s*([A-Z][A-Z0-9_]+)=/gm)].map((m) => m[1] ?? ""),
  );

  it("documenta TODAS las variables que valida el esquema", () => {
    const missing = KNOWN_ENV_VARS.filter((k) => !documented.has(k));
    expect(missing).toEqual([]);
  });

  it("solo contiene placeholders: no arranca sin reemplazar la master key", () => {
    const values = Object.fromEntries(
      [...template.matchAll(/^([A-Z][A-Z0-9_]+)=(.*)$/gm)].map((m): [string, string] => [
        m[1] ?? "",
        (m[2] ?? "").split("#")[0]?.trim() ?? "",
      ]),
    );
    expect(() => parseEnv(values)).toThrow(/GUARDIAN_ROOT_V1/);
    expect(parseEnv({ ...values, GUARDIAN_ROOT_V1: "ab".repeat(32) }).signing.alg).toBe("ES256");
  });

  it("define los defaults de OAuth y exige login-ui https en producción", () => {
    const c = parseEnv(BASE);
    expect(c.oauth.loginUiUrl).toBe("http://localhost:5174");
    expect(c.oauth.cookieSameSite).toBe("Strict");
    expect(c.oauth.authCodeTtlSeconds).toBe(60);
    expect(c.login.maxFailedAttempts).toBe(5);
    const prod = {
      ...BASE,
      NODE_ENV: "production",
      MASTER_KEY_ALLOW_ENV_IN_PRODUCTION: "true",
      ISSUER_URL: "https://auth.example.com",
    };
    expect(() => parseEnv(prod)).toThrow(/LOGIN_UI_URL/);
    expect(() => parseEnv({ ...prod, LOGIN_UI_URL: "http://ui.example.com" })).toThrow(
      /LOGIN_UI_URL/,
    );
    expect(parseEnv({ ...prod, LOGIN_UI_URL: "https://auth.example.com/" }).oauth.loginUiUrl).toBe(
      "https://auth.example.com",
    );
    expect(() => parseEnv({ ...BASE, COOKIE_SAME_SITE: "None" })).toThrow(ConfigError);
  });

  describe("origen de admin-console y audiencia del autoservicio", () => {
    it("fuera de producción, admin-console y la audiencia propia tienen default", () => {
      const c = parseEnv(BASE);
      expect(c.oauth.adminConsoleUrl).toBe("http://localhost:5175");
      expect(c.selfApi.audience).toBe(`${c.issuer}/v1/me`);
      expect(
        parseEnv({ ...BASE, SELF_API_AUDIENCE: "https://api.example.com/me" }).selfApi,
      ).toEqual({
        audience: "https://api.example.com/me",
      });
    });

    it("en producción no hay default (sin consola no se acepta su origen) y exige https y solo origen", () => {
      const prod = {
        ...BASE,
        NODE_ENV: "production",
        ISSUER_URL: "https://auth.example.com",
        LOGIN_UI_URL: "https://login.example.com",
        MASTER_KEY_ALLOW_ENV_IN_PRODUCTION: "true",
      };
      expect(parseEnv(prod).oauth.adminConsoleUrl).toBeUndefined();
      expect(
        parseEnv({ ...prod, ADMIN_CONSOLE_URL: "https://admin.example.com/" }).oauth
          .adminConsoleUrl,
      ).toBe("https://admin.example.com");
      expect(() => parseEnv({ ...prod, ADMIN_CONSOLE_URL: "http://admin.example.com" })).toThrow(
        /ADMIN_CONSOLE_URL/,
      );
      expect(() =>
        parseEnv({ ...prod, ADMIN_CONSOLE_URL: "https://admin.example.com/ui" }),
      ).toThrow(/ADMIN_CONSOLE_URL/);
    });
  });

  describe("GUARDIAN_BRANDING_FONT_ORIGINS y rangos de la política de login", () => {
    it("por defecto no admite ninguna fuente externa; acepta orígenes https normalizados", () => {
      expect(parseEnv(BASE).branding.fontOrigins).toEqual([]);
      expect(
        parseEnv({
          ...BASE,
          GUARDIAN_BRANDING_FONT_ORIGINS:
            "https://fonts.example.com, https://static.example.org:8443/",
        }).branding.fontOrigins,
      ).toEqual(["https://fonts.example.com", "https://static.example.org:8443"]);
    });

    it("rechaza http, paths y valores que no son origen", () => {
      for (const bad of [
        "http://fonts.example.com",
        "https://fonts.example.com/css",
        "fonts",
        "*",
      ]) {
        expect(() => parseEnv({ ...BASE, GUARDIAN_BRANDING_FONT_ORIGINS: bad })).toThrow(
          /GUARDIAN_BRANDING_FONT_ORIGINS/,
        );
      }
    });

    it("los rangos de LOGIN_* salen de la misma fuente que la validación de la API", () => {
      expect(() => parseEnv({ ...BASE, LOGIN_MAX_FAILED_ATTEMPTS: "2" })).toThrow();
      expect(() => parseEnv({ ...BASE, LOGIN_MAX_FAILED_ATTEMPTS: "51" })).toThrow();
      expect(parseEnv({ ...BASE, LOGIN_MAX_FAILED_ATTEMPTS: "50" }).login.maxFailedAttempts).toBe(
        50,
      );
    });
  });
});

describe("provider de master key `pkcs11` (roadmap, sin implementar)", () => {
  it("falla el arranque con un mensaje claro que dice qué usar, antes de tocar nada", () => {
    for (const env of [{}, { NODE_ENV: "production" }]) {
      let error: unknown;
      try {
        parseEnv({ ...BASE, ...env, MASTER_KEY_PROVIDER: "pkcs11" });
      } catch (e) {
        error = e;
      }
      expect(error).toBeInstanceOf(ConfigError);
      const problems = (error as ConfigError).problems.join(" | ");
      expect(problems).toMatch(/MASTER_KEY_PROVIDER=pkcs11 no está implementado/);
      expect(problems).toMatch(/env.*file.*db/);
    }
  });
});

describe("claims mapeados permitidos (GUARDIAN_MAPPED_CLAIMS_ALLOWED)", () => {
  it("por defecto no se permite ninguno", () => {
    expect(parseEnv(BASE).mapping.allowedClaims).toEqual([]);
  });

  it("lista separada por comas, sin espacios sobrantes", () => {
    expect(
      parseEnv({ ...BASE, GUARDIAN_MAPPED_CLAIMS_ALLOWED: "dept, tier ,region" }).mapping
        .allowedClaims,
    ).toEqual(["dept", "tier", "region"]);
  });

  it("rechaza los reservados (sub, iss, aud, exp, iat, nbf, jti, scope, cnf, tenant...) y los nombres inseguros", () => {
    for (const bad of [
      "sub",
      "iss",
      "aud",
      "exp",
      "iat",
      "nbf",
      "jti",
      "scope",
      "cnf",
      "tenant",
      "dept,SUB",
      "con espacio",
      "1x",
      "a.b",
    ]) {
      expect(() => parseEnv({ ...BASE, GUARDIAN_MAPPED_CLAIMS_ALLOWED: bad })).toThrow(
        /GUARDIAN_MAPPED_CLAIMS_ALLOWED/,
      );
    }
  });
});

describe("PASSWORD_EXPIRY_WARNING_DAYS", () => {
  it("por defecto 0 (apagado); acepta 0 a 365 y rechaza lo demás", () => {
    expect(parseEnv(BASE).password.expiryWarningDays).toBe(0);
    expect(
      parseEnv({ ...BASE, PASSWORD_EXPIRY_WARNING_DAYS: "14" }).password.expiryWarningDays,
    ).toBe(14);
    for (const bad of ["-1", "366", "abc", "1.5"]) {
      expect(() => parseEnv({ ...BASE, PASSWORD_EXPIRY_WARNING_DAYS: bad })).toThrow(
        /PASSWORD_EXPIRY_WARNING_DAYS/,
      );
    }
  });
});
