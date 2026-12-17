import { canonicalEmail, hasAlias, normalizeDomain, normalizeEmail } from "./email-normalizer";

describe("normalizeEmail", () => {
  it("recorta, pasa el dominio a minúsculas y no toca la parte local", () => {
    expect(normalizeEmail("  Ana.Perez@Example.COM ")).toEqual({
      local: "Ana.Perez",
      domain: "example.com",
      email: "Ana.Perez@example.com",
    });
  });

  it("quita el punto final del dominio", () => {
    expect(normalizeEmail("a@example.com.")?.domain).toBe("example.com");
  });

  it("convierte IDN a punycode", () => {
    expect(normalizeEmail("a@bücher.example")?.domain).toBe("xn--bcher-kva.example");
    expect(normalizeEmail("a@BÜCHER.example.")?.email).toBe("a@xn--bcher-kva.example");
  });

  it.each([
    "",
    "sin-arroba.example.com",
    "dos@@example.com",
    "a@b@example.com",
    "@example.com",
    "a@",
    "a b@example.com",
    "a@exa mple.com",
    "a@-bad.example.com",
    "a@bad-.example.com",
    "a@localhost",
    "a@.example.com",
    "a@exa..mple.com",
    "a@exa_mple.com",
    `${"x".repeat(65)}@example.com`,
    `a@${"x".repeat(64)}.example.com`,
    `${"x".repeat(64)}@${"y".repeat(60)}.${"z".repeat(60)}.${"w".repeat(60)}.${"v".repeat(60)}.com`,
    `a@example.com${"x".repeat(600)}`,
    "a\u0000b@example.com",
  ])("rechaza %j como malformada", (raw) => {
    expect(normalizeEmail(raw)).toBeUndefined();
  });

  it("acepta una parte local de exactamente 64 octetos y el total de 254", () => {
    expect(normalizeEmail(`${"x".repeat(64)}@example.com`)).toBeDefined();
    const domain = `${"a".repeat(63)}.${"b".repeat(63)}.${"c".repeat(63)}.${"d".repeat(55)}.com`;
    const local = "x".repeat(254 - domain.length - 1);
    expect(normalizeEmail(`${local}@${domain}`)).toBeDefined();
    expect(normalizeEmail(`${local}xx@${domain}`)).toBeUndefined();
  });
});

describe("normalizeDomain", () => {
  it("normaliza y valida", () => {
    expect(normalizeDomain("Example.ORG.")).toBe("example.org");
    expect(normalizeDomain("nodot")).toBeUndefined();
    expect(normalizeDomain("")).toBeUndefined();
  });
});

describe("canonicalEmail / hasAlias (oleada 16a)", () => {
  const n = (raw: string) => {
    const e = normalizeEmail(raw);
    if (e === undefined) throw new Error("inválido");
    return e;
  };

  it("quita todo desde el primer + y no toca los puntos ni las mayúsculas de la parte local", () => {
    expect(canonicalEmail(n("Ana.P+promo+2@Example.com")).email).toBe("Ana.P@example.com");
    expect(canonicalEmail(n("ana@example.com")).email).toBe("ana@example.com");
  });

  it("si la parte local quedaría vacía, conserva la original", () => {
    expect(canonicalEmail(n("+x@example.com")).email).toBe("+x@example.com");
  });

  it("hasAlias detecta el +", () => {
    expect(hasAlias(n("a+b@example.com"))).toBe(true);
    expect(hasAlias(n("a@example.com"))).toBe(false);
  });
});
