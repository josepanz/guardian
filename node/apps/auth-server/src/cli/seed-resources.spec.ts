import { FakePrisma } from "../../test/support/fake-prisma";
import { applyResources, parseResources } from "./seed-resources";

const doc = [
  {
    identifier: "https://api.example.com",
    name: "Orders API",
    permissions: [
      "orders:read",
      { key: "orders:write", description: { es: "Escribir", en: "Write" } },
    ],
    roles: { "orders-admin": ["orders:read", "orders:write"], "orders-viewer": ["orders:read"] },
  },
];

describe("parseResources", () => {
  it("acepta la forma corta y larga de los permisos", () => {
    const problems: string[] = [];
    const [r] = parseResources(doc, problems);
    expect(problems).toEqual([]);
    expect(r?.permissions).toEqual([
      { key: "orders:read", description: null },
      { key: "orders:write", description: { es: "Escribir", en: "Write" } },
    ]);
    expect(parseResources(undefined, problems)).toEqual([]);
  });

  it("informa nombres de campo, nunca valores", () => {
    const problems: string[] = [];
    parseResources(
      [
        { identifier: "con espacio", name: "x" },
        { identifier: "a", name: "A", permissions: ["Mal:Key"] },
        { identifier: "b", name: "B", permissions: ["x:y"], roles: { r: ["otro:permiso"] } },
        { identifier: "b", name: "B2" },
        "no-objeto",
      ],
      problems,
    );
    expect(problems).toEqual([
      "seed.json resources[0].identifier: inválido",
      "seed.json resources[1].permissions: clave inválida",
      "seed.json resources[2].roles.r: solo claves del catálogo del recurso",
      "seed.json resources[3].identifier: repetido",
      "seed.json resources[4]: debe ser un objeto",
    ]);
    expect(problems.join()).not.toContain("con espacio");
    expect(problems.join()).not.toContain("Mal:Key");
  });
});

describe("applyResources", () => {
  const seeds = parseResources(doc, []);

  it("crea todo y es idempotente (la segunda corrida no agrega nada)", async () => {
    const fake = new FakePrisma();
    const tenant = await fake.tenant.create({ data: { slug: "t", name: "T" } });
    const tx = fake as never;
    const first = await applyResources(tx, String(tenant.id), seeds);
    expect(first).toEqual({ resourcesCreated: 1, permissionsAdded: 2, grantsAdded: 3 });
    expect(await applyResources(tx, String(tenant.id), seeds)).toEqual({
      resourcesCreated: 0,
      permissionsAdded: 0,
      grantsAdded: 0,
    });
    expect(fake.role.rows.map((r) => r.name).sort()).toEqual(["orders-admin", "orders-viewer"]);
  });

  it("no resucita un recurso con borrado lógico", async () => {
    const fake = new FakePrisma();
    const tenant = await fake.tenant.create({ data: { slug: "t", name: "T" } });
    await fake.resourceServer.create({
      data: {
        tenantId: tenant.id,
        identifier: "https://api.example.com",
        name: "Orders API",
        deletedAt: new Date(),
      },
    });
    expect(await applyResources(fake as never, String(tenant.id), seeds)).toEqual({
      resourcesCreated: 0,
      permissionsAdded: 0,
      grantsAdded: 0,
    });
    expect(fake.resourcePermission.rows).toHaveLength(0);
  });
});
