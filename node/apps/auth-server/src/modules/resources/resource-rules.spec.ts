import {
  descriptionProblem,
  isValidResourceIdentifier,
  isValidResourcePermissionKey,
  normalizeDescription,
  tokenPermissions,
} from "./resource-rules";

describe("isValidResourcePermissionKey", () => {
  it("acepta la gramática cerrada (1 a 4 segmentos) y el comodín solo al final", () => {
    for (const ok of ["orders", "orders:read", "orders:items:read", "a_b-c:x1:*", "orders:*"]) {
      expect(isValidResourcePermissionKey(ok)).toBe(true);
    }
  });

  it("rechaza mayúsculas, vacíos, comodín en medio o mezclado, y más de 4 segmentos", () => {
    for (const bad of [
      "",
      "Orders:read",
      "1orders:read",
      "orders:",
      ":read",
      "orders:*:read",
      "orders:re*d",
      "*:read",
      "a:b:c:d:e",
      "orders:read write",
      `${"a".repeat(42)}:read`,
    ]) {
      expect(isValidResourcePermissionKey(bad)).toBe(false);
    }
  });
});

describe("isValidResourceIdentifier", () => {
  it("URI absoluta o id sin espacios ni comodines", () => {
    expect(isValidResourceIdentifier("https://api.example.com/orders")).toBe(true);
    expect(isValidResourceIdentifier("orders-api")).toBe(true);
    expect(isValidResourceIdentifier("orders api")).toBe(false);
    expect(isValidResourceIdentifier("https://*.example.com")).toBe(false);
    expect(isValidResourceIdentifier("")).toBe(false);
  });
});

describe("descripción i18n", () => {
  it("solo es/en/pt con texto acotado", () => {
    expect(descriptionProblem(undefined)).toBeNull();
    expect(descriptionProblem({ es: "Leer", en: "Read", pt: "Ler" })).toBeNull();
    expect(descriptionProblem({ fr: "Lire" })).toBe("description");
    expect(descriptionProblem({ es: "" })).toBe("description");
    expect(descriptionProblem({ es: "x".repeat(201) })).toBe("description");
    expect(descriptionProblem(["es"])).toBe("description");
    expect(descriptionProblem("texto")).toBe("description");
  });

  it("normaliza descartando lo que no es es/en/pt", () => {
    expect(normalizeDescription({ es: "Leer", zz: "x" })).toEqual({ es: "Leer" });
    expect(normalizeDescription({})).toBeNull();
    expect(normalizeDescription(null)).toBeNull();
  });
});

describe("tokenPermissions", () => {
  const catalog = ["orders:read", "orders:write", "orders:*"];

  it("usuario: intersección de lo asignado con el catálogo (nunca claves ajenas)", () => {
    expect(
      tokenPermissions({
        catalog,
        granted: ["orders:write", "billing:read", "orders:read"],
        scope: "openid",
      }),
    ).toEqual(["orders:read", "orders:write"]);
  });

  it("usuario: el scope que nombra permisos del catálogo acota el claim, nunca lo amplía", () => {
    expect(
      tokenPermissions({ catalog, granted: ["orders:read"], scope: "openid orders:read" }),
    ).toEqual(["orders:read"]);
    expect(tokenPermissions({ catalog, granted: ["orders:read"], scope: "orders:write" })).toEqual(
      [],
    );
    expect(
      tokenPermissions({
        catalog,
        granted: ["orders:read", "orders:write"],
        scope: "orders:read",
      }),
    ).toEqual(["orders:read"]);
  });

  it("M2M: solo los scopes del cliente que están en el catálogo", () => {
    expect(
      tokenPermissions({ catalog, granted: undefined, scope: "orders:read billing:read" }),
    ).toEqual(["orders:read"]);
    expect(tokenPermissions({ catalog, granted: undefined, scope: "openid" })).toEqual([]);
  });

  it("sin duplicados y en orden estable", () => {
    expect(
      tokenPermissions({
        catalog,
        granted: ["orders:write", "orders:read", "orders:read"],
        scope: "",
      }),
    ).toEqual(["orders:read", "orders:write"]);
  });
});
