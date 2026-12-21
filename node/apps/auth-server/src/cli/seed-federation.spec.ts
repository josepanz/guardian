import { generateKeyPairSync } from "node:crypto";
import type { RawEnv } from "../core/config";
import { applyFederationSources, parseFederationSources } from "./seed-federation";
import { resolveSeedPlan } from "./seed-settings";

const pem = generateKeyPairSync("ec", { namedCurve: "prime256v1" })
  .privateKey.export({ type: "pkcs8", format: "pem" })
  .toString();
const read = (files: Record<string, string>) => (path: string) => {
  const v = files[path];
  if (v === undefined) throw new Error("ENOENT");
  return v;
};
const parse = (raw: unknown, env: RawEnv = {}, files: Record<string, string> = {}) => {
  const problems: string[] = [];
  const out = parseFederationSources(raw, env, read(files), problems);
  return { out, problems };
};

describe("federationSources del seed", () => {
  it("sin la clave no hay fuentes", () => {
    expect(parse(undefined)).toEqual({ out: [], problems: [] });
  });

  it("Google con el secreto en una variable: aplica el preset y no guarda el secreto en el archivo", () => {
    const { out, problems } = parse(
      [
        {
          preset: "google",
          config: { clientId: "id.apps.example.com" },
          secretEnv: "GOOGLE_SECRET",
        },
      ],
      { GOOGLE_SECRET: "s3cr3t" },
    );
    expect(problems).toEqual([]);
    expect(out).toHaveLength(1);
    expect(out[0]).toMatchObject({
      name: "Google",
      preset: "google",
      enabled: true,
      secret: "s3cr3t",
      config: {
        provider: "google",
        issuer: "https://accounts.google.com",
        clientId: "id.apps.example.com",
      },
    });
    expect(JSON.stringify(out[0]?.config)).not.toContain("s3cr3t");
  });

  it("Apple con la .p8 en un archivo montado (se quita solo el salto final)", () => {
    const { out, problems } = parse(
      [
        {
          preset: "apple",
          name: "Apple ID",
          enabled: false,
          config: {
            clientId: "com.example.web",
            teamId: "TEAM123456",
            keyId: "KEY1234567",
            audiences: ["com.example.app"],
          },
          secretFile: "/run/secrets/apple.p8",
        },
      ],
      {},
      { "/run/secrets/apple.p8": `${pem.trimEnd()}\n` },
    );
    expect(problems).toEqual([]);
    expect(out[0]).toMatchObject({ name: "Apple ID", enabled: false });
    expect(out[0]?.secret?.endsWith("-----END PRIVATE KEY-----")).toBe(true);
  });

  it("sin secreto disponible la fuente se parsea con secret undefined (se omite al aplicar)", () => {
    const base = { preset: "google", config: { clientId: "id" } };
    expect(parse([{ ...base, secretEnv: "NO_EXISTE" }]).out[0]?.secret).toBeUndefined();
    expect(parse([{ ...base, secretFile: "/no/existe" }]).out[0]?.secret).toBeUndefined();
    expect(parse([base]).out[0]?.secret).toBeUndefined();
  });

  it("problemas con nombres de campo, nunca valores", () => {
    const bad = (item: Record<string, unknown>) => parse([item], { S: "x" }).problems.join(" | ");
    expect(parse("no es lista").problems[0]).toContain("federationSources");
    expect(bad({ preset: "facebook" })).toContain("federationSources[0].preset");
    expect(
      bad({ preset: "google", config: { clientId: "id" }, secretEnv: "S", secretFile: "/x" }),
    ).toContain("secretEnv o secretFile");
    expect(bad({ preset: "google", config: { clientId: "id" }, secretEnv: "minúscula" })).toContain(
      "secretEnv",
    );
    expect(bad({ preset: "google", config: {}, secretEnv: "S" })).toContain("config.clientId");
    expect(bad({ preset: "apple", config: { clientId: "c" }, secretEnv: "S" })).toContain(
      "config.teamId",
    );
    expect(
      bad({
        preset: "google",
        config: { clientId: "c", allowedHostedDomains: ["no host"] },
        secretEnv: "S",
      }),
    ).toContain("config.allowedHostedDomains");
    expect(
      parse(
        [{ preset: "apple", config: { clientId: "c", teamId: "T", keyId: "K" }, secretEnv: "S" }],
        {
          S: "no es una clave",
        },
      ).problems.join(),
    ).toContain("EC P-256");
    expect(
      parse([
        { preset: "google", config: { clientId: "a" } },
        { preset: "google", config: { clientId: "b" } },
      ]).problems.join(),
    ).toContain("repetido");
    // un valor de secreto nunca aparece en los problemas
    expect(
      parse([{ preset: "apple", config: {}, secretEnv: "S" }], {
        S: "valor-secreto-xyz",
      }).problems.join(),
    ).not.toContain("valor-secreto-xyz");
  });

  it("entra al plan del seed junto con el resto del archivo", () => {
    const file = JSON.stringify({
      federationSources: [
        { preset: "google", config: { clientId: "id" }, secretEnv: "GOOGLE_SECRET" },
      ],
    });
    const plan = resolveSeedPlan(
      {
        GUARDIAN_SEED_ADMIN_EMAIL: "root@example.com",
        GUARDIAN_SEED_ADMIN_PASSWORD: "una-clave-bien-larga-1",
        GUARDIAN_SEED_FILE: "/seed.json",
        GOOGLE_SECRET: "abc",
      },
      { dryRun: false },
      read({ "/seed.json": file }),
    );
    expect(plan.federationSources.map((f) => f.name)).toEqual(["Google"]);
  });

  describe("aplicación idempotente", () => {
    const seeds = parse(
      [
        { preset: "google", config: { clientId: "id" }, secretEnv: "G" },
        { preset: "apple", config: { clientId: "c", teamId: "T", keyId: "K" } },
      ],
      { G: "s" },
    ).out;
    const makeTx = (existing: string[]) => {
      const created: Record<string, unknown>[] = [];
      const tx = {
        identitySource: {
          findFirst: ({ where }: { where: { name: string } }) =>
            Promise.resolve(existing.includes(where.name) ? { id: "x" } : null),
          create: ({ data }: { data: Record<string, unknown> }) => {
            created.push(data);
            return Promise.resolve(data);
          },
        },
      };
      return { tx: tx as never, created };
    };
    const deps = { seal: (id: string, s: string) => `sealed:${id}:${String(s.length)}` };

    it("crea lo que falta, omite lo que no tiene secreto y no toca lo existente", async () => {
      const first = makeTx([]);
      const report = await applyFederationSources(first.tx, "t1", seeds, deps, () => "id-1");
      expect(report).toEqual({ created: 1, unchanged: 0, skipped: ["Apple"] });
      expect(first.created[0]).toMatchObject({
        id: "id-1",
        tenantId: "t1",
        kind: "oidc_federation",
        name: "Google",
        secretCiphertext: "sealed:id-1:1",
      });
      expect(JSON.stringify(first.created)).not.toContain('"s"');
      const again = makeTx(["Google", "Apple"]);
      expect(await applyFederationSources(again.tx, "t1", seeds, deps, () => "id-2")).toEqual({
        created: 0,
        unchanged: 2,
        skipped: [],
      });
      expect(again.created).toEqual([]);
    });
  });
});
