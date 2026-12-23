import { generateClientSecret } from "@josepanz/guardian-core";
import type { RawEnv } from "../core/config";
import { applyOAuthClients, parseOAuthClients } from "./seed-oauth-clients";
import type { ResourceSeed } from "./seed-resources";
import { resolveSeedPlan } from "./seed-settings";

const read = (files: Record<string, string>) => (path: string) => {
  const v = files[path];
  if (v === undefined) throw new Error("ENOENT");
  return v;
};
const API = "https://api.example.com";
const resources: ResourceSeed[] = [
  {
    identifier: API,
    name: "API de ejemplo",
    permissions: [
      { key: "orders:read", description: null },
      { key: "orders:write", description: null },
    ],
    roles: {},
  },
];
const SECRET = generateClientSecret();
const parse = (
  raw: unknown,
  env: RawEnv = {},
  files: Record<string, string> = {},
  production = false,
) => {
  const problems: string[] = [];
  const out = parseOAuthClients(raw, env, read(files), resources, production, problems);
  return { out, problems };
};

/** Los cuatro clientes de ejemplo de la guía (todo example.com / example.org). */
const examples = [
  {
    kind: "web",
    clientId: "example-web",
    name: "Web confidencial",
    redirectUris: ["https://app.example.com/callback"],
    postLogoutRedirectUris: ["https://app.example.com/"],
    secretEnv: "EXAMPLE_WEB_SECRET",
  },
  {
    kind: "spa",
    clientId: "example-spa",
    redirectUris: ["https://spa.example.com/callback"],
    allowedOrigins: ["https://spa.example.com"],
  },
  { kind: "native", clientId: "example-native", redirectUris: ["com.example.app:/callback"] },
  {
    kind: "m2m",
    clientId: "example-service",
    permissions: { [API]: ["orders:read"] },
    secretEnv: "EXAMPLE_M2M_SECRET",
  },
];

describe("oauthClients del seed", () => {
  it("sin la clave no hay clientes", () => {
    expect(parse(undefined)).toEqual({ out: [], problems: [] });
  });

  it("acepta los cuatro tipos de ejemplo y no guarda el secreto en el archivo", () => {
    const { out, problems } = parse(examples, {
      EXAMPLE_WEB_SECRET: SECRET,
      EXAMPLE_M2M_SECRET: generateClientSecret(),
    });
    expect(problems).toEqual([]);
    expect(out.map((c) => [c.kind, c.clientId, c.secret !== undefined])).toEqual([
      ["web", "example-web", true],
      ["spa", "example-spa", false],
      ["native", "example-native", false],
      ["m2m", "example-service", true],
    ]);
    expect(JSON.stringify(examples)).not.toContain(SECRET);
  });

  it("el secreto puede venir de un archivo montado (se quita solo el salto final)", () => {
    const { out, problems } = parse(
      [{ ...examples[3], secretEnv: undefined, secretFile: "/run/secrets/m2m" }],
      {},
      { "/run/secrets/m2m": `${SECRET}\n` },
    );
    expect(problems).toEqual([]);
    expect(out[0]?.secret).toBe(SECRET);
  });

  it("sin secreto disponible el cliente queda en el plan (se omite al aplicar)", () => {
    const { out, problems } = parse([examples[0]]);
    expect(problems).toEqual([]);
    expect(out[0]).toMatchObject({ clientId: "example-web", secret: undefined, needsSecret: true });
  });

  it("un secreto con formato inválido es un error, sin mostrar el valor", () => {
    const { problems } = parse([examples[0]], { EXAMPLE_WEB_SECRET: "no-es-un-secreto-valido" });
    expect(problems).toEqual([
      "oauthClients[0]: el secreto no tiene el formato de guardian (gcs1_...)",
    ]);
    expect(problems.join()).not.toContain("no-es-un-secreto-valido");
  });

  it("usa las reglas de la API de administración (redirects, esquemas, grants)", () => {
    const bad = parse([
      { kind: "web", clientId: "a-web", redirectUris: ["https://*.example.com/cb"] },
      { kind: "web", clientId: "b-web", redirectUris: ["http://app.example.com/cb"] },
      { kind: "native", clientId: "c-nat", redirectUris: ["https://example.com/cb", "x:/y"] },
      { kind: "web", clientId: "d-web" },
    ]);
    expect(bad.problems).toContain("oauthClients[0].redirectUris");
    expect(bad.problems).toContain("oauthClients[3].redirectUris.required");
    // http a un host que no es loopback no pasa fuera de loopback ni en producción
    expect(bad.problems).toContain("oauthClients[1].redirectUris");
    expect(bad.problems.some((p) => p.startsWith("oauthClients[2]"))).toBe(true);
    expect(parse(examples.slice(0, 1), {}, {}, true).problems).toEqual([]);
  });

  it("razones por nombre de campo: tipo, clientId, reservados, repetidos y límites", () => {
    const { problems } = parse([
      { kind: "otro", clientId: "ok-uno" },
      {
        kind: "spa",
        clientId: "guardian-console",
        redirectUris: ["https://a.example.com/cb"],
        allowedOrigins: ["https://a.example.com"],
      },
      {
        kind: "spa",
        clientId: "Mal Id",
        redirectUris: ["https://a.example.com/cb"],
        allowedOrigins: ["https://a.example.com"],
      },
      { ...examples[1], clientId: "example-spa" },
      { ...examples[1], clientId: "example-spa" },
      { kind: "spa", clientId: "sin-origen", redirectUris: ["https://a.example.com/cb"] },
      "no-objeto",
    ]);
    expect(problems).toEqual([
      "oauthClients[0].kind: web, spa, native o m2m",
      "oauthClients[1].clientId: inválido o reservado",
      "oauthClients[2].clientId: inválido o reservado",
      "oauthClients[4].clientId: repetido",
      "oauthClients[5].allowedOrigins: obligatorio en spa",
      "oauthClients[6]: debe ser un objeto",
    ]);
    expect(parse({}).problems[0]).toContain("debe ser una lista");
  });

  it("m2m: sin `scopes` lleva como scopes las claves de sus permisos; con `scopes` respeta los del seed", () => {
    const m2m = (scopes?: string[]) => ({
      kind: "m2m",
      clientId: "m-scopes",
      secretEnv: "EXAMPLE_M2M_SECRET",
      permissions: { [API]: ["orders:read", "orders:write"] },
      ...(scopes === undefined ? {} : { scopes }),
    });
    const env = { EXAMPLE_M2M_SECRET: SECRET };
    expect(parse([m2m()], env).out[0]?.scopes).toEqual(["orders:read", "orders:write"]);
    expect(parse([m2m(["api"])], env).out[0]?.scopes).toEqual(["api"]);
  });

  it("m2m: solo permisos del catálogo de recursos declarados, y no usa redirects", () => {
    const { problems } = parse([
      { kind: "m2m", clientId: "m-uno", permissions: { "https://otra.example.com": ["x:y"] } },
      { kind: "m2m", clientId: "m-dos", permissions: { [API]: ["orders:delete"] } },
      { kind: "m2m", clientId: "m-tres" },
      {
        kind: "m2m",
        clientId: "m-cuatro",
        permissions: { [API]: ["orders:read"] },
        redirectUris: ["https://a.example.com/cb"],
      },
      {
        kind: "web",
        clientId: "w-uno",
        redirectUris: ["https://a.example.com/cb"],
        permissions: {},
      },
    ]);
    expect(problems).toEqual(
      expect.arrayContaining([
        "oauthClients[0].permissions: el recurso debe estar declarado en resources",
        "oauthClients[1].permissions: solo claves del catálogo del recurso",
        "oauthClients[2].permissions: obligatorio en m2m (recurso -> claves)",
        "oauthClients[3]: m2m no usa redirectUris ni allowedOrigins",
        "oauthClients[4].permissions: solo en m2m",
      ]),
    );
  });

  it("un cliente público no lleva secreto", () => {
    expect(parse([{ ...examples[1], secretEnv: "X" }]).problems).toContain(
      "oauthClients[0]: un cliente spa es público y no lleva secreto",
    );
  });

  it("entra al plan del seed junto con resources", () => {
    const file = JSON.stringify({
      resources: [{ identifier: API, name: "API", permissions: ["orders:read"] }],
      oauthClients: [examples[2], examples[3]],
    });
    const plan = resolveSeedPlan(
      {
        GUARDIAN_SEED_ADMIN_EMAIL: "root@example.com",
        GUARDIAN_SEED_ADMIN_PASSWORD: "una-clave-bien-larga-1",
        GUARDIAN_SEED_FILE: "/seed.json",
        EXAMPLE_M2M_SECRET: SECRET,
      },
      { dryRun: false },
      read({ "/seed.json": file }),
    );
    expect(plan.oauthClients.map((c) => c.clientId)).toEqual(["example-native", "example-service"]);
  });

  describe("aplicación idempotente", () => {
    const seeds = parse(examples, { EXAMPLE_M2M_SECRET: SECRET }).out; // web sin secreto: se omite
    const makeTx = (existing: string[]) => {
      const clients: Record<string, unknown>[] = [];
      const secrets: Record<string, unknown>[] = [];
      const grants: Record<string, unknown>[] = [];
      const tx = {
        client: {
          findFirst: ({ where }: { where: { clientId: string } }) =>
            Promise.resolve(existing.includes(where.clientId) ? { id: "x" } : null),
          create: ({ data }: { data: Record<string, unknown> }) => {
            clients.push(data);
            return Promise.resolve({ ...data, id: `id-${String(data.clientId)}` });
          },
        },
        clientSecret: {
          create: ({ data }: { data: Record<string, unknown> }) => {
            secrets.push(data);
            return Promise.resolve(data);
          },
        },
        resourceServer: {
          findFirst: ({ where }: { where: { identifier: string } }) =>
            Promise.resolve(where.identifier === API ? { id: "res-1" } : null),
        },
        resourcePermission: {
          findFirst: ({ where }: { where: { key: string } }) =>
            Promise.resolve({ id: `perm-${where.key}` }),
        },
        clientResourcePermission: {
          create: ({ data }: { data: Record<string, unknown> }) => {
            grants.push(data);
            return Promise.resolve(data);
          },
        },
      };
      return { tx: tx as never, clients, secrets, grants };
    };
    const deps = { hashSecret: (s: string) => ({ hash: `h:${String(s.length)}`, version: 3 }) };

    it("crea lo que falta, guarda solo el hash y asigna los permisos del M2M", async () => {
      const first = makeTx([]);
      const report = await applyOAuthClients(first.tx, "t1", seeds, deps);
      expect(report).toEqual({
        created: 3,
        unchanged: 0,
        permissionsGranted: 1,
        skipped: ["example-web"],
      });
      const byId = Object.fromEntries(first.clients.map((c) => [String(c.clientId), c]));
      expect(byId["example-spa"]).toMatchObject({
        type: "public",
        tokenEndpointAuthMethod: "none",
        grantTypes: ["authorization_code", "refresh_token"],
        allowedOrigins: ["https://spa.example.com"],
      });
      expect(byId["example-native"]).toMatchObject({
        type: "public",
        applicationType: "native",
        trustedFirstParty: true,
        requireConsent: false,
        redirectUris: ["com.example.app:/callback"],
      });
      expect(byId["example-service"]).toMatchObject({
        type: "confidential",
        grantTypes: ["client_credentials"],
        audiences: [API],
        scopes: ["orders:read"], // sin `scopes` en el seed: client_credentials funciona de entrada
        tokenEndpointAuthMethod: "client_secret_basic",
      });
      expect(first.secrets).toEqual([
        {
          clientId: "id-example-service",
          secretHash: `h:${String(SECRET.length)}`,
          masterKeyVersion: 3,
          hint: SECRET.slice(-4),
          generation: 1,
        },
      ]);
      expect(first.grants).toEqual([
        {
          tenantId: "t1",
          clientId: "id-example-service",
          resourcePermissionId: "perm-orders:read",
        },
      ]);
      expect(JSON.stringify([first.clients, first.secrets])).not.toContain(SECRET);
    });

    it("no toca lo existente ni sus permisos", async () => {
      const again = makeTx(["example-spa", "example-native", "example-service", "example-web"]);
      expect(await applyOAuthClients(again.tx, "t1", seeds, deps)).toEqual({
        created: 0,
        unchanged: 4,
        permissionsGranted: 0,
        skipped: [],
      });
      expect(again.clients).toEqual([]);
      expect(again.grants).toEqual([]);
    });
  });
});
