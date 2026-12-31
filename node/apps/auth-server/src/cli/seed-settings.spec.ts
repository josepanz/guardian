import {
  parseSeedArgs,
  resolveSeedDryRun,
  resolveSeedPlan,
  SeedConfigError,
  type SeedArgs,
} from "./seed-settings";

const GOOD = "una-clave-larga-y-unica-2026";
const env = (over: Record<string, string | undefined> = {}) => ({
  GUARDIAN_SEED_ADMIN_EMAIL: "Admin@Example.com",
  GUARDIAN_SEED_ADMIN_PASSWORD: GOOD,
  ...over,
});
const none: SeedArgs = { dryRun: false };
const files = (map: Record<string, string>) => (path: string) => {
  const v = map[path];
  if (v === undefined) throw new Error("ENOENT");
  return v;
};
const problems = (fn: () => unknown): string[] => {
  try {
    fn();
  } catch (e) {
    if (e instanceof SeedConfigError) return [...e.problems];
    throw e;
  }
  return [];
};

describe("parseSeedArgs", () => {
  it("acepta --file, --confirm y --dry-run", () => {
    expect(parseSeedArgs(["--file", "/s.json", "--confirm", "platform", "--dry-run"])).toEqual({
      file: "/s.json",
      confirm: "platform",
      dryRun: true,
    });
    expect(parseSeedArgs([])).toEqual({ file: undefined, confirm: undefined, dryRun: false });
  });

  it("rechaza argumentos desconocidos o sin valor (y la contraseña nunca se pasa por argumento)", () => {
    for (const bad of [["--password", "x"], ["--file"], ["--file", "--dry-run"], ["suelto"]]) {
      expect(parseSeedArgs(bad)).toBeUndefined();
    }
  });
});

describe("resolveSeedDryRun", () => {
  it("la bandera o GUARDIAN_SEED_DRY_RUN=true activan el dry-run; la variable no apaga la bandera", () => {
    expect(resolveSeedDryRun({}, { dryRun: false })).toBe(false);
    expect(resolveSeedDryRun({}, { dryRun: true })).toBe(true);
    expect(resolveSeedDryRun({ GUARDIAN_SEED_DRY_RUN: "true" }, { dryRun: false })).toBe(true);
    expect(resolveSeedDryRun({ GUARDIAN_SEED_DRY_RUN: " TRUE " }, { dryRun: false })).toBe(true);
    expect(resolveSeedDryRun({ GUARDIAN_SEED_DRY_RUN: "false" }, { dryRun: true })).toBe(true);
    expect(resolveSeedDryRun({ GUARDIAN_SEED_DRY_RUN: "false" }, { dryRun: false })).toBe(false);
    expect(resolveSeedDryRun({ GUARDIAN_SEED_DRY_RUN: "" }, { dryRun: false })).toBe(false);
  });

  it("un valor que no sea true/false es error de uso (undefined: exit 2)", () => {
    for (const v of ["1", "yes", "si", "dry"]) {
      expect(resolveSeedDryRun({ GUARDIAN_SEED_DRY_RUN: v }, { dryRun: false })).toBeUndefined();
      expect(resolveSeedDryRun({ GUARDIAN_SEED_DRY_RUN: v }, { dryRun: true })).toBeUndefined();
    }
  });
});

describe("resolveSeedPlan", () => {
  it("defaults: tenant platform, nombre Platform, admin en minúsculas", () => {
    const plan = resolveSeedPlan(env(), none);
    expect(plan).toMatchObject({
      tenant: { slug: "platform", name: "Platform" },
      admin: { email: "admin@example.com", displayName: "Admin", password: GOOD },
      production: false,
    });
  });

  it("falla cerrado sin contraseña (no hay valor por defecto, ni en desarrollo) y sin email", () => {
    expect(
      problems(() => resolveSeedPlan(env({ GUARDIAN_SEED_ADMIN_PASSWORD: undefined }), none)),
    ).toEqual([expect.stringContaining("GUARDIAN_SEED_ADMIN_PASSWORD")]);
    expect(
      problems(() => resolveSeedPlan(env({ GUARDIAN_SEED_ADMIN_EMAIL: undefined }), none)),
    ).toEqual([expect.stringContaining("GUARDIAN_SEED_ADMIN_EMAIL")]);
  });

  it("valida largo de la contraseña, la de ejemplo, slug y email; los problemas nunca incluyen valores", () => {
    const bad = problems(() =>
      resolveSeedPlan(
        env({
          GUARDIAN_SEED_ADMIN_PASSWORD: "corta",
          GUARDIAN_SEED_TENANT_SLUG: "Mal Slug",
          GUARDIAN_SEED_ADMIN_EMAIL: "no-es-email",
        }),
        none,
      ),
    );
    expect(bad).toHaveLength(3);
    expect(bad.join(" ")).not.toMatch(/corta|Mal Slug|no-es-email/);
    expect(
      problems(() =>
        resolveSeedPlan(env({ GUARDIAN_SEED_ADMIN_PASSWORD: "ChangeMe-dev-only-0001" }), none),
      ),
    ).toHaveLength(1);
    expect(
      problems(() => resolveSeedPlan(env({ GUARDIAN_SEED_ADMIN_PASSWORD: "x".repeat(129) }), none)),
    ).toHaveLength(1);
  });

  it("la contraseña puede venir de un archivo montado (se quita solo el salto de línea final)", () => {
    const read = files({ "/run/secrets/pw": `${GOOD}\n` });
    const plan = resolveSeedPlan(
      env({
        GUARDIAN_SEED_ADMIN_PASSWORD: undefined,
        GUARDIAN_SEED_ADMIN_PASSWORD_FILE: "/run/secrets/pw",
      }),
      none,
      read,
    );
    expect(plan.admin.password).toBe(GOOD);
    expect(
      problems(() =>
        resolveSeedPlan(env({ GUARDIAN_SEED_ADMIN_PASSWORD_FILE: "/run/secrets/pw" }), none, read),
      ),
    ).toEqual([expect.stringContaining("no los dos")]);
    expect(
      problems(() =>
        resolveSeedPlan(
          env({
            GUARDIAN_SEED_ADMIN_PASSWORD: undefined,
            GUARDIAN_SEED_ADMIN_PASSWORD_FILE: "/nada",
          }),
          none,
          read,
        ),
      ).join(" "),
    ).toContain("archivo ilegible");
  });

  it("archivo JSON de seed: lo define todo y las variables tienen precedencia", () => {
    const read = files({
      "/seed.json": JSON.stringify({
        tenant: { slug: "acme-id", name: "Acme ID" },
        admin: { email: "root@example.org", displayName: "Root", passwordFile: "/pw" },
      }),
      "/pw": GOOD,
    });
    const plan = resolveSeedPlan({}, { dryRun: false, file: "/seed.json" }, read);
    expect(plan).toMatchObject({
      tenant: { slug: "acme-id", name: "Acme ID" },
      admin: { email: "root@example.org", displayName: "Root", password: GOOD },
    });
    const over = resolveSeedPlan(
      { GUARDIAN_SEED_TENANT_SLUG: "otro", GUARDIAN_SEED_FILE: "/seed.json" },
      none,
      read,
    );
    expect(over.tenant.slug).toBe("otro");
    expect(
      problems(() =>
        resolveSeedPlan({}, { dryRun: false, file: "/roto.json" }, files({ "/roto.json": "{no" })),
      ),
    ).toContain("GUARDIAN_SEED_FILE: archivo ilegible o no es JSON válido");
  });

  it("GUARDIAN_SEED_FILE_OPTIONAL=true: un archivo ausente equivale a no tener archivo; uno inválido sigue fallando", () => {
    const enoent = (): string => {
      throw Object.assign(new Error("no existe"), { code: "ENOENT" });
    };
    const opt = env({ GUARDIAN_SEED_FILE: "/run/seed.json", GUARDIAN_SEED_FILE_OPTIONAL: "true" });
    expect(resolveSeedPlan(opt, none, enoent).tenant.slug).toBe("platform");
    expect(
      problems(() => resolveSeedPlan(env({ GUARDIAN_SEED_FILE: "/run/seed.json" }), none, enoent)),
    ).toContain("GUARDIAN_SEED_FILE: archivo ilegible o no es JSON válido");
    expect(
      problems(() => resolveSeedPlan(opt, none, files({ "/run/seed.json": "{no" }))),
    ).toContain("GUARDIAN_SEED_FILE: archivo ilegible o no es JSON válido");
    expect(
      problems(() => resolveSeedPlan(opt, { dryRun: false, file: "/run/seed.json" }, enoent)),
    ).toContain("GUARDIAN_SEED_FILE: archivo ilegible o no es JSON válido");
  });

  it("producción: exige que la confirmación sea EXACTAMENTE el slug del tenant", () => {
    const prod = { NODE_ENV: "production" };
    expect(problems(() => resolveSeedPlan(env(prod), none))).toEqual([
      expect.stringContaining("confirmación"),
    ]);
    expect(
      problems(() => resolveSeedPlan(env({ ...prod, GUARDIAN_SEED_CONFIRM: "otro" }), none)),
    ).toHaveLength(1);
    expect(
      problems(() => resolveSeedPlan(env({ ...prod, GUARDIAN_SEED_CONFIRM: "yes" }), none)),
    ).toHaveLength(1);
    const ok = resolveSeedPlan(env({ ...prod, GUARDIAN_SEED_CONFIRM: "platform" }), none);
    expect(ok.production).toBe(true);
    expect(resolveSeedPlan(env(prod), { dryRun: false, confirm: "platform" }).tenant.slug).toBe(
      "platform",
    );
    // fuera de producción no hace falta
    expect(resolveSeedPlan(env(), none).production).toBe(false);
  });
});

describe("clientMfa del seed.json", () => {
  const withFile = (doc: unknown) =>
    resolveSeedPlan(
      env(),
      { file: "/s.json", dryRun: false },
      files({ "/s.json": JSON.stringify(doc) }),
    );

  it("acepta la política MFA de los clientes BFF y por defecto no declara nada", () => {
    expect(resolveSeedPlan(env(), none).clientMfa).toEqual({});
    const plan = withFile({
      clientMfa: { "guardian-console": { mode: "required", allowedFactors: ["totp"] } },
    });
    expect(plan.clientMfa).toEqual({
      "guardian-console": { mode: "required", allowedFactors: ["totp"] },
    });
  });

  it("rechaza clientes desconocidos y políticas inválidas sin mostrar valores", () => {
    const list = problems(() =>
      withFile({ clientMfa: { otro: { mode: "required" }, "guardian-account": { mode: "off" } } }),
    );
    expect(list).toEqual([
      "seed.json clientMfa: client_id desconocido",
      "seed.json clientMfa.guardian-account: política inválida",
    ]);
  });
});

describe("resolveSeedPlan: plazos de la transacción", () => {
  const TIMEOUT = "GUARDIAN_SEED_TX_TIMEOUT_MS";
  const MAX_WAIT = "GUARDIAN_SEED_TX_MAX_WAIT_MS";

  it("sin variables (o vacías) usa los del servidor: 10000 y 5000", () => {
    for (const over of [{}, { [TIMEOUT]: "", [MAX_WAIT]: "  " }]) {
      expect(resolveSeedPlan(env(over), none).transaction).toEqual({
        timeout: 10_000,
        maxWait: 5_000,
      });
    }
  });

  it("acepta enteros positivos hasta el tope", () => {
    const plan = resolveSeedPlan(env({ [TIMEOUT]: "600000", [MAX_WAIT]: "30000" }), none);
    expect(plan.transaction).toEqual({ timeout: 600_000, maxWait: 30_000 });
  });

  it("un valor inválido es un error de configuración que nombra la variable", () => {
    for (const bad of ["0", "-1", "1.5", "1e4", "diez", "600001"]) {
      for (const name of [TIMEOUT, MAX_WAIT]) {
        expect(
          problems(() => resolveSeedPlan(env({ [name]: bad }), none)),
          `${name}=${bad}`,
        ).toEqual([`${name}: entero entre 1 y 600000 (milisegundos)`]);
      }
    }
  });
});
