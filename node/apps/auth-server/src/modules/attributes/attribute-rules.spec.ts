import {
  applyAttributes,
  attributeClaims,
  attributeFromCsv,
  attributeToCsv,
  csvCell,
  definitionProblems,
  isValidDate,
  maskPii,
  selfAttributes,
  toDef,
  visibleAttributes,
  MASK,
  MAX_LIST_ITEMS,
  MAX_ROW_BYTES,
  type AttributeDef,
  type DefinitionInput,
} from "./attribute-rules";

const label = { es: "Etiqueta", en: "Label", pt: "Rótulo" };
const input = (over: Partial<DefinitionInput> = {}): DefinitionInput => ({
  entity: "user",
  key: "department",
  label,
  type: "string",
  ...over,
});
const def = (over: Partial<DefinitionInput> = {}): AttributeDef => toDef(input(over));

describe("definitionProblems", () => {
  it("acepta una definición mínima y una completa", () => {
    expect(definitionProblems(input(), [])).toEqual([]);
    expect(
      definitionProblems(
        input({
          type: "string",
          required: true,
          maxLength: 40,
          pattern: "[A-Z]{2}-\\d+",
          editableBy: "self",
          pii: true,
          claim: { name: "dept", scope: "profile" },
          defaultValue: "AB-1",
        }),
        ["dept"],
      ),
    ).toEqual([]);
  });

  it.each([
    ["Dept", "key"],
    ["1abc", "key"],
    ["a".repeat(41), "key"],
    ["con-guion", "key"],
    ["__proto__", "key"],
    ["constructor", "key.reserved"],
    ["prototype", "key.reserved"],
    ["tenant_id", "key.reserved"],
    ["ext", "key.reserved"],
  ])("rechaza la clave %s (%s)", (key, reason) => {
    expect(definitionProblems(input({ key }), [])).toContain(reason);
  });

  it("exige etiqueta en es/en/pt y sin control", () => {
    expect(definitionProblems(input({ label: { es: "x", en: "y" } }), [])).toEqual(["label.pt"]);
    expect(definitionProblems(input({ label: { ...label, en: "a\u0000b" } }), [])).toEqual([
      "label.en",
    ]);
    expect(definitionProblems(input({ label: "texto" }), [])).toContain("label");
  });

  it("valida tipo, bordes y opciones", () => {
    expect(definitionProblems(input({ type: "object" }), [])).toEqual(["type"]);
    expect(definitionProblems(input({ type: "enum" }), [])).toEqual(["options"]);
    expect(definitionProblems(input({ type: "enum", options: ["a", "a"] }), [])).toEqual([
      "options",
    ]);
    expect(definitionProblems(input({ type: "enum", options: ["a", "b"] }), [])).toEqual([]);
    expect(definitionProblems(input({ options: ["a"] }), [])).toEqual(["options.notApplicable"]);
    expect(definitionProblems(input({ type: "integer", min: 5, max: 1 }), [])).toEqual([
      "min.greaterThanMax",
    ]);
    expect(definitionProblems(input({ type: "boolean", min: 1 }), [])).toEqual([
      "min.notApplicable",
    ]);
    expect(definitionProblems(input({ maxLength: 1001 }), [])).toEqual(["maxLength"]);
    expect(definitionProblems(input({ type: "integer", maxLength: 3 }), [])).toEqual([
      "maxLength.notApplicable",
    ]);
  });

  it("el pattern debe compilar en RE2 (sin lookahead ni backreferences)", () => {
    expect(definitionProblems(input({ pattern: "(?=a)b" }), [])).toEqual(["pattern"]);
    expect(definitionProblems(input({ pattern: "(a)\\1" }), [])).toEqual(["pattern"]);
    expect(definitionProblems(input({ pattern: "[" }), [])).toEqual(["pattern"]);
  });

  it("self solo aplica a la entidad user", () => {
    expect(definitionProblems(input({ entity: "tenant", editableBy: "self" }), [])).toEqual([
      "editableBy.selfOnlyUser",
    ]);
    expect(definitionProblems(input({ editableBy: "nadie" }), [])).toEqual(["editableBy"]);
  });

  it("el claim exige nombre no reservado, en la allowlist, y un scope sano", () => {
    expect(
      definitionProblems(input({ claim: { name: "sub", scope: "profile" } }), ["sub"]),
    ).toEqual(["claim.name"]);
    expect(
      definitionProblems(input({ claim: { name: "roles2", scope: "profile" } }), ["otro"]),
    ).toEqual(["claim.name.notAllowed"]);
    expect(definitionProblems(input({ claim: { name: "dept", scope: "a b" } }), ["dept"])).toEqual([
      "claim.scope",
    ]);
    expect(
      definitionProblems(input({ claim: { name: "ext", scope: "profile" } }), ["ext"]),
    ).toEqual(["claim.name"]);
  });

  it("el valor por defecto cumple las reglas de su tipo", () => {
    expect(definitionProblems(input({ type: "integer", defaultValue: 1.5 }), [])).toEqual([
      "defaultValue",
    ]);
    expect(definitionProblems(input({ type: "integer", defaultValue: 3 }), [])).toEqual([]);
  });
});

describe("applyAttributes — tipos y límites", () => {
  const defs: AttributeDef[] = [
    def({ key: "name_txt", maxLength: 10 }),
    def({ key: "age", type: "integer", min: 0, max: 150 }),
    def({ key: "score", type: "number", min: 0 }),
    def({ key: "active", type: "boolean" }),
    def({ key: "born", type: "date" }),
    def({ key: "tier", type: "enum", options: ["free", "pro"] }),
    def({ key: "tags", type: "string_list", maxLength: 5 }),
    def({ key: "code", pattern: "[A-Z]{2}-\\d{3}" }),
  ];
  const run = (patch: unknown, current: unknown = {}) =>
    applyAttributes(defs, current, patch, { actor: "admin", mode: "update" });

  it("guarda valores válidos, ordenados por clave", () => {
    const r = run({
      tier: "pro",
      age: 30,
      active: true,
      born: "2000-02-29",
      tags: ["a", "b"],
      code: "AB-123",
    });
    expect(r.ok).toBe(true);
    expect(Object.keys(r.value)).toEqual(["active", "age", "born", "code", "tags", "tier"]);
  });

  it.each([
    [{ age: "30" }, "age.type"],
    [{ age: 1.5 }, "age.type"],
    [{ age: -1 }, "age.min"],
    [{ age: 151 }, "age.max"],
    [{ score: Number.NaN }, "score.type"],
    [{ score: Infinity }, "score.type"],
    [{ active: "true" }, "active.type"],
    [{ born: "2023-02-30" }, "born.type"],
    [{ born: "2023-2-3" }, "born.type"],
    [{ tier: "gold" }, "tier.option"],
    [{ name_txt: "x".repeat(11) }, "name_txt.maxLength"],
    [{ tags: ["abcdef"] }, "tags.maxLength"],
    [{ tags: "a" }, "tags.type"],
    [{ tags: [1] }, "tags.type"],
    [{ tags: [["a"]] }, "tags.type"],
    [{ code: "ab-123" }, "code.pattern"],
    [{ code: "AB-1234" }, "code.pattern"],
  ])("rechaza %j con %s", (patch, reason) => {
    const r = run(patch);
    expect(r.ok).toBe(false);
    expect(r.problems).toContain(reason);
  });

  it("rechaza objetos anidados y listas de objetos", () => {
    expect(run({ name_txt: { a: 1 } }).problems).toEqual(["name_txt.type"]);
    expect(run({ tags: [{ a: 1 }] }).problems).toEqual(["tags.type"]);
    expect(run({ tags: [null] }).problems).toEqual(["tags.type"]);
  });

  it("rechaza más de 50 ítems en una lista", () => {
    const big = [def({ key: "many", type: "string_list" })];
    const r = applyAttributes(
      big,
      {},
      { many: Array.from({ length: MAX_LIST_ITEMS + 1 }, () => "x") },
      { actor: "admin", mode: "update" },
    );
    expect(r.problems).toEqual(["many.items"]);
  });

  it("rechaza textos de más de 1000 caracteres aunque maxLength no esté", () => {
    const d = [def({ key: "free_txt" })];
    const r = applyAttributes(
      d,
      {},
      { free_txt: "x".repeat(1001) },
      { actor: "admin", mode: "update" },
    );
    expect(r.problems).toEqual(["free_txt.maxLength"]);
  });

  it("rechaza caracteres de control, NUL y sustitutos sueltos", () => {
    expect(run({ name_txt: "a\u0000b" }).problems).toEqual(["name_txt.type"]);
    expect(run({ name_txt: "a\u0007b" }).problems).toEqual(["name_txt.type"]);
    expect(run({ name_txt: "\ud800" }).problems).toEqual(["name_txt.type"]);
    expect(run({ name_txt: "ok\ttab" }).ok).toBe(true);
  });

  it("null borra el campo", () => {
    const r = run({ age: null }, { age: 20, tier: "pro" });
    expect(r.value).toEqual({ tier: "pro" });
  });

  it("el tope de 4 KiB por fila", () => {
    const many = Array.from({ length: 30 }, (_, i) =>
      def({ key: `f${String(i)}`, maxLength: 1000 }),
    );
    const patch = Object.fromEntries(many.map((d) => [d.key, "x".repeat(200)]));
    const r = applyAttributes(many, {}, patch, { actor: "admin", mode: "update" });
    expect(Buffer.byteLength(JSON.stringify(patch))).toBeGreaterThan(MAX_ROW_BYTES);
    expect(r.problems).toEqual(["attributes.tooLarge"]);
  });

  it("el patch debe ser un objeto plano", () => {
    for (const bad of [null, [], "x", 3]) {
      expect(run(bad).problems).toEqual(["attributes.type"]);
    }
  });

  it("más de 50 claves en el parche se corta antes de evaluar", () => {
    const patch = Object.fromEntries(Array.from({ length: 51 }, (_, i) => [`k${String(i)}`, "x"]));
    expect(run(patch).problems).toEqual(["attributes.tooMany"]);
  });
});

describe("applyAttributes — claves no declaradas y contaminación de prototipo", () => {
  const defs = [def({ key: "dept" })];
  const run = (patch: unknown) =>
    applyAttributes(defs, {}, patch, { actor: "admin", mode: "update" });

  it("rechaza claves no declaradas con su nombre si es presentable", () => {
    expect(run({ nope: "x" }).problems).toEqual(["nope.unknown"]);
  });

  it("no repite claves no presentables (inyección en el mensaje)", () => {
    expect(run({ "a'; DROP TABLE x;--": "x" }).problems).toEqual(["attributes.key"]);
    expect(run({ "<script>": "x" }).problems).toEqual(["attributes.key"]);
  });

  it("__proto__ como clave propia (JSON.parse) es rechazado y no contamina", () => {
    const patch: unknown = JSON.parse('{"__proto__": {"polluted": true}, "dept": "x"}');
    const r = run(patch);
    expect(r.ok).toBe(false);
    expect(r.problems).toEqual(["attributes.key"]);
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    expect(Object.prototype.hasOwnProperty.call(r.value, "polluted")).toBe(false);
  });

  it("constructor y prototype no pasan aunque estuvieran declarados a mano", () => {
    const evil = [{ ...def({ key: "dept" }), key: "constructor" }];
    const r = applyAttributes(evil, {}, { constructor: "x" }, { actor: "admin", mode: "update" });
    expect(r.ok).toBe(false);
    expect(r.problems).toEqual(["constructor.unknown"]);
    const r2 = run({ prototype: "x" });
    expect(r2.problems).toEqual(["prototype.unknown"]);
  });

  it("lo guardado con claves ajenas se ignora y no se propaga", () => {
    const stored: unknown = JSON.parse('{"__proto__": {"x": 1}, "dept": "a", "viejo": "z"}');
    const r = applyAttributes(defs, stored, {}, { actor: "admin", mode: "update" });
    expect(r.value).toEqual({ dept: "a" });
    expect(visibleAttributes(defs, stored)).toEqual({ dept: "a" });
  });

  it("el resultado no hereda propiedades del objeto base", () => {
    const r = run({ dept: "x" });
    expect(Object.getPrototypeOf(r.value) === Object.prototype).toBe(true);
    expect(Object.keys(r.value)).toEqual(["dept"]);
  });
});

describe("applyAttributes — creación, defaults, required y autoservicio", () => {
  const defs = [
    def({ key: "must", required: true }),
    def({ key: "lang", defaultValue: "es" }),
    def({ key: "nick", editableBy: "self" }),
    def({ key: "need_self", editableBy: "self", required: true }),
  ];

  it("al crear aplica defaults y exige los required", () => {
    const bad = applyAttributes(defs, {}, {}, { actor: "admin", mode: "create" });
    expect(bad.problems).toEqual(["must.required", "need_self.required"]);
    const ok = applyAttributes(
      defs,
      {},
      { must: "a", need_self: "b" },
      { actor: "admin", mode: "create" },
    );
    expect(ok.value).toEqual({ lang: "es", must: "a", need_self: "b" });
  });

  it("no se puede borrar un required", () => {
    const r = applyAttributes(
      defs,
      { must: "a" },
      { must: null },
      { actor: "admin", mode: "update" },
    );
    expect(r.problems).toEqual(["must.required"]);
  });

  it("self solo toca los campos editableBy self", () => {
    const r = applyAttributes(
      defs,
      {},
      { nick: "n", lang: "en" },
      { actor: "self", mode: "update" },
    );
    expect(r.problems).toEqual(["lang.readonly"]);
    const ok = applyAttributes(defs, {}, { nick: "n" }, { actor: "self", mode: "update" });
    expect(ok.value).toEqual({ nick: "n" });
  });

  it("al registrarse (self/create) solo se exigen los required de self", () => {
    const r = applyAttributes(defs, {}, {}, { actor: "self", mode: "create" });
    expect(r.problems).toEqual(["need_self.required"]);
  });
});

describe("claims de atributos", () => {
  const defs = [
    def({ key: "dept", claim: { name: "dept", scope: "profile" } }),
    def({ key: "level", type: "integer", claim: { name: "level", scope: "org" } }),
    def({ key: "tags", type: "string_list", claim: { name: "tags", scope: "profile" } }),
    def({ key: "plain" }),
  ];
  const stored = { dept: "ventas", level: 3, tags: ["a"], plain: "x" };
  const allowed = ["dept", "level", "tags"];

  it("sale solo dentro de `ext` y solo con el scope pedido", () => {
    expect(attributeClaims(defs, stored, new Set(["profile"]), allowed)).toEqual({
      ext: { dept: "ventas", tags: ["a"] },
    });
    expect(attributeClaims(defs, stored, new Set(["profile", "org"]), allowed)).toEqual({
      ext: { dept: "ventas", level: 3, tags: ["a"] },
    });
    expect(attributeClaims(defs, stored, new Set(["openid"]), allowed)).toEqual({});
  });

  it("exige que el nombre siga en la allowlist actual", () => {
    expect(attributeClaims(defs, stored, new Set(["profile"]), ["tags"])).toEqual({
      ext: { tags: ["a"] },
    });
    expect(attributeClaims(defs, stored, new Set(["profile"]), [])).toEqual({});
  });

  it("nunca emite un claim reservado; los demás siguen encerrados en `ext`", () => {
    const withClaim = (key: string, name: string): AttributeDef => ({
      ...def({ key }),
      claim: { name, scope: "profile" },
    });
    const evil = [withClaim("x1", "sub"), withClaim("x2", "roles"), withClaim("x3", "permissions")];
    const out = attributeClaims(evil, { x1: "a", x2: "b", x3: "c" }, new Set(["profile"]), [
      "sub",
      "roles",
      "permissions",
    ]);
    expect(out).toEqual({ ext: { roles: "b" } });
    expect(Object.keys(out)).toEqual(["ext"]);
  });

  it("descarta valores guardados que ya no cumplen el tipo", () => {
    expect(attributeClaims(defs, { level: "3" }, new Set(["org"]), allowed)).toEqual({});
  });
});

describe("PII, autoservicio y vistas", () => {
  const defs = [
    def({ key: "doc", pii: true }),
    def({ key: "dept" }),
    def({ key: "nick", editableBy: "self" }),
  ];
  it("enmascara los campos pii", () => {
    expect(maskPii(defs, { doc: "123", dept: "x" })).toEqual({ doc: MASK, dept: "x" });
  });
  it("selfAttributes filtra por editableBy", () => {
    expect(selfAttributes(defs, { doc: "1", nick: "n" })).toEqual({ nick: "n" });
  });
});

describe("CSV", () => {
  it.each(["=SUM(A1)", "+1", "-1", "@cmd", "\tx", "\rx"])("neutraliza la fórmula %j", (v) => {
    expect(csvCell(v).replace(/^"/, "").startsWith("'")).toBe(true);
  });
  it("entrecomilla comas, comillas y saltos", () => {
    expect(csvCell('a,"b"')).toBe('"a,""b"""');
    expect(csvCell(null)).toBe("");
  });
  it("convierte listas y tipos de ida y vuelta", () => {
    expect(attributeToCsv(["a", "b"])).toBe("a|b");
    const tags = def({ key: "tags", type: "string_list" });
    expect(attributeFromCsv(tags, "a|b")).toEqual(["a", "b"]);
    const n = def({ key: "n", type: "integer" });
    expect(attributeFromCsv(n, "12")).toBe(12);
    expect(attributeFromCsv(n, "doce")).toBe("doce");
    expect(attributeFromCsv(n, "")).toBeNull();
    const b = def({ key: "b", type: "boolean" });
    expect(attributeFromCsv(b, "true")).toBe(true);
    expect(attributeFromCsv(b, "si")).toBe("si");
  });
});

describe("isValidDate", () => {
  it("valida el calendario", () => {
    expect(isValidDate("2024-02-29")).toBe(true);
    expect(isValidDate("2023-02-29")).toBe(false);
    expect(isValidDate("2023-13-01")).toBe(false);
  });
});
