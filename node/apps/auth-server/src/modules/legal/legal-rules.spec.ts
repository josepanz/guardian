import {
  contentProblems,
  currentDocuments,
  isLegalType,
  missingAcceptance,
  normalizeContent,
  type LegalDocLike,
} from "./legal-rules";

const NOW = new Date("2027-01-10T00:00:00.000Z");
const day = (n: number): Date => new Date(NOW.getTime() + n * 86_400_000);

const doc = (
  id: string,
  type: string,
  version: number,
  over: Partial<LegalDocLike> = {},
): LegalDocLike => ({
  id,
  type,
  version,
  required: true,
  effectiveFrom: day(-30),
  deletedAt: null,
  ...over,
});

describe("contenido de un documento legal", () => {
  it("acepta enlace https y/o texto por idioma", () => {
    expect(contentProblems({ es: { url: "https://example.com/terminos" } })).toEqual([]);
    expect(
      contentProblems({ en: { text: "Short text" }, pt: { url: "https://example.org/x" } }),
    ).toEqual([]);
  });

  it("razones cerradas, sin eco del valor", () => {
    expect(contentProblems(null)).toEqual(["content"]);
    expect(contentProblems({})).toEqual(["content.empty"]);
    expect(contentProblems({ fr: { text: "x" } })).toEqual(
      expect.arrayContaining(["content.lang"]),
    );
    expect(contentProblems({ es: { url: "http://example.com" } })).toContain("content.url");
    expect(contentProblems({ es: { url: "javascript:alert(1)" } })).toContain("content.url");
    expect(contentProblems({ es: { url: "https://user:pw@example.com/" } })).toContain(
      "content.url",
    );
    expect(contentProblems({ es: { url: "https://example.com/a b" } })).toContain("content.url");
    expect(contentProblems({ es: { text: "   " } })).toContain("content.text");
    expect(contentProblems({ es: { text: "x".repeat(2001) } })).toContain("content.text");
    expect(contentProblems({ es: { text: "ok", html: "<b>" } })).toContain("content");
    expect(contentProblems({ es: {} })).toContain("content");
  });

  it("normaliza: solo idiomas y campos conocidos, texto recortado", () => {
    expect(normalizeContent({ es: { text: "  hola  ", x: 1 }, fr: { text: "x" } })).toEqual({
      es: { text: "hola" },
    });
  });

  it("el catálogo de tipos es cerrado", () => {
    expect(isLegalType("terms")).toBe(true);
    expect(isLegalType("privacy")).toBe(true);
    expect(isLegalType("cookies")).toBe(false);
  });
});

describe("versión vigente y 'falta aceptar'", () => {
  it("vigente = la viva más alta cuya vigencia ya empezó; una futura no cuenta todavía", () => {
    const docs = [
      doc("t1", "terms", 1),
      doc("t2", "terms", 2),
      doc("t3", "terms", 3, { effectiveFrom: day(5) }),
      doc("t4", "terms", 4, { deletedAt: day(-1) }),
      doc("p1", "privacy", 1),
    ];
    expect(currentDocuments(docs, NOW).map((d) => d.id)).toEqual(["p1", "t2"]);
    expect(currentDocuments(docs, day(6)).map((d) => d.id)).toEqual(["p1", "t3"]);
  });

  it("falta lo bloqueante vigente que no se aceptó; una versión nueva obliga a reaceptar", () => {
    const docs = [doc("t1", "terms", 1), doc("p1", "privacy", 1, { required: false })];
    expect(missingAcceptance(docs, new Set(), NOW).map((d) => d.id)).toEqual(["t1"]);
    expect(missingAcceptance(docs, new Set(["t1"]), NOW)).toEqual([]);
    const v2 = [...docs, doc("t2", "terms", 2)];
    expect(missingAcceptance(v2, new Set(["t1"]), NOW).map((d) => d.id)).toEqual(["t2"]);
  });

  it("sin documentos, o solo informativos o futuros, no falta nada", () => {
    expect(missingAcceptance([], new Set(), NOW)).toEqual([]);
    expect(
      missingAcceptance([doc("p1", "privacy", 1, { required: false })], new Set(), NOW),
    ).toEqual([]);
    expect(
      missingAcceptance([doc("t1", "terms", 1, { effectiveFrom: day(1) })], new Set(), NOW),
    ).toEqual([]);
  });

  it("si la versión vigente es informativa, no bloquea aunque una anterior fuera obligatoria", () => {
    const docs = [doc("t1", "terms", 1), doc("t2", "terms", 2, { required: false })];
    expect(missingAcceptance(docs, new Set(), NOW)).toEqual([]);
  });
});
