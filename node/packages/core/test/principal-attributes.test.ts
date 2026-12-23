// Atributos extensibles del token (oleada 22): lectura tipada y cautelosa del claim `ext`.
import { describe, expect, it } from "vitest";
import {
  ATTRIBUTES_CLAIM,
  attributeAs,
  principalAttributes,
  principalFromClaims,
} from "../src/index.js";

const principal = (ext: unknown) =>
  principalFromClaims("bearer", { sub: "u1", scope: "openid profile", ext });

describe("principalAttributes", () => {
  it("lee valores planos y listas de textos bajo ext", () => {
    const a = principalAttributes(
      principal({ dept: "ventas", level: 3, vip: true, tags: ["a", "b"] }),
    );
    expect({ ...a }).toEqual({ dept: "ventas", level: 3, vip: true, tags: ["a", "b"] });
    expect(ATTRIBUTES_CLAIM).toBe("ext");
  });

  it("sin ext, o con algo que no es un objeto, devuelve vacío", () => {
    for (const ext of [undefined, null, "x", 3, ["a"]]) {
      expect(Object.keys(principalAttributes(principal(ext)))).toEqual([]);
    }
  });

  it("descarta objetos anidados, listas de otra cosa, números no finitos y textos enormes", () => {
    const a = principalAttributes(
      principal({
        nested: { a: 1 },
        mixed: ["a", 1],
        nan: Number.NaN,
        inf: Number.POSITIVE_INFINITY,
        big: "x".repeat(1001),
        many: Array.from({ length: 51 }, () => "x"),
        ok: "bien",
      }),
    );
    expect(Object.keys(a)).toEqual(["ok"]);
  });

  it("ignora nombres no válidos y no se contamina con __proto__ ni constructor", () => {
    const ext = JSON.parse(
      '{"__proto__": {"polluted": true}, "constructor": "c", "bad name": "x", "9x": "y", "ok": "z"}',
    ) as unknown;
    const a = principalAttributes(principal(ext));
    expect(Object.getPrototypeOf(a)).toBeNull();
    expect(Object.keys(a).sort()).toEqual(["constructor", "ok"]);
    expect(a.constructor).toBe("c");
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
  });

  it("los lectores tipados devuelven el valor solo si es del tipo pedido", () => {
    const a = principalAttributes(principal({ s: "t", n: 2, b: false, l: ["x"] }));
    expect(attributeAs.string(a, "s")).toBe("t");
    expect(attributeAs.string(a, "n")).toBeUndefined();
    expect(attributeAs.number(a, "n")).toBe(2);
    expect(attributeAs.boolean(a, "b")).toBe(false);
    expect(attributeAs.list(a, "l")).toEqual(["x"]);
    expect(attributeAs.list(a, "s")).toBeUndefined();
    expect(attributeAs.string(a, "no-existe")).toBeUndefined();
  });

  it("la copia de la lista no comparte referencia con el claim", () => {
    const ext = { l: ["a"] };
    const a = principalAttributes(principal(ext));
    expect(attributeAs.list(a, "l")).not.toBe(ext.l);
  });
});
