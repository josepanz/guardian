import { FakePrisma } from "../../test/support/fake-prisma";
import { applyLegalDocuments, parseLegalDocuments } from "./seed-legal";

const doc = [
  { type: "terms", content: { es: { url: "https://example.com/terminos" } } },
  { type: "privacy", required: false, content: { en: { text: "We keep little data." } } },
];

describe("parseLegalDocuments", () => {
  it("acepta la forma declarada y `required` es true por defecto", () => {
    const problems: string[] = [];
    const out = parseLegalDocuments(doc, problems);
    expect(problems).toEqual([]);
    expect(out.map((d) => [d.type, d.required])).toEqual([
      ["terms", true],
      ["privacy", false],
    ]);
    expect(parseLegalDocuments(undefined, problems)).toEqual([]);
  });

  it("informa nombres de campo, nunca valores", () => {
    const problems: string[] = [];
    parseLegalDocuments(
      [
        { type: "cookies", content: {} },
        { type: "terms", content: { es: { url: "http://inseguro.example.com/secreto" } } },
        { type: "privacy", required: "si", content: { es: { text: "x" } } },
        { type: "privacy", content: { es: { text: "x" } } },
        { type: "privacy", content: { es: { text: "y" } } },
        7,
      ],
      problems,
    );
    expect(problems).toEqual([
      "seed.json legalDocuments[0].type: inválido",
      "seed.json legalDocuments[1].content: inválido",
      "seed.json legalDocuments[2].required: debe ser booleano",
      "seed.json legalDocuments[4].type: repetido",
      "seed.json legalDocuments[5]: debe ser un objeto",
    ]);
    expect(problems.join()).not.toContain("secreto");
  });
});

describe("applyLegalDocuments", () => {
  it("crea la versión 1 y es idempotente: un tipo que ya tuvo documento no se toca", async () => {
    const fake = new FakePrisma();
    const tenant = await fake.tenant.create({ data: { slug: "t", name: "T" } });
    const seeds = parseLegalDocuments(doc, []);
    const tx = fake as never;
    const now = new Date("2027-01-10T00:00:00.000Z");
    expect(await applyLegalDocuments(tx, String(tenant.id), seeds, now)).toEqual({
      documentsCreated: 2,
    });
    expect(await applyLegalDocuments(tx, String(tenant.id), seeds, now)).toEqual({
      documentsCreated: 0,
    });
    expect(fake.legalDocument.rows.map((r) => [r.type, r.version, r.required])).toEqual([
      ["terms", 1, true],
      ["privacy", 1, false],
    ]);
    // Aunque el texto cambie en el seed, no se publica otra versión (eso se hace por la API).
    const changed = parseLegalDocuments(
      [{ type: "terms", content: { es: { url: "https://example.com/otro" } } }],
      [],
    );
    expect(await applyLegalDocuments(tx, String(tenant.id), changed, now)).toEqual({
      documentsCreated: 0,
    });
  });
});
