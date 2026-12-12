import { describe, expect, it } from "vitest";
import { bool, items, num, obj, page, record, str, strOrNull, strings, withDefault } from "./parse";

describe("parsers", () => {
  it("los primitivos solo aceptan su tipo exacto", () => {
    expect(str("a")).toBe("a");
    expect(str(1)).toBeUndefined();
    expect(strOrNull(null)).toBeNull();
    expect(strOrNull(3)).toBeUndefined();
    expect(bool(false)).toBe(false);
    expect(bool("true")).toBeUndefined();
    expect(num(0)).toBe(0);
    expect(num("0")).toBeUndefined();
    expect(strings(["a", "b"])).toEqual(["a", "b"]);
    expect(strings(["a", 1])).toBeUndefined();
    expect(strings("a")).toBeUndefined();
    expect(record({ a: 1 })).toEqual({ a: 1 });
    expect(record([])).toBeUndefined();
    expect(record(null)).toBeUndefined();
    expect(withDefault(bool, true)("x")).toBe(true);
  });

  it("obj descarta el objeto entero si falta o sobra mal un campo requerido", () => {
    const p = obj<{ id: string; n: number }>({ id: str, n: num });
    expect(p({ id: "a", n: 1, extra: true })).toEqual({ id: "a", n: 1 });
    expect(p({ id: "a" })).toBeUndefined();
    expect(p({ id: 1, n: 1 })).toBeUndefined();
    expect(p(null)).toBeUndefined();
    expect(p([])).toBeUndefined();
  });

  it("page descarta los ítems inválidos y entiende el cursor", () => {
    const p = page(obj<{ id: string }>({ id: str }));
    expect(p({ items: [{ id: "a" }, { nope: 1 }, "x"], nextCursor: "c" })).toEqual({
      items: [{ id: "a" }],
      nextCursor: "c",
    });
    expect(p({ items: [], nextCursor: null })?.nextCursor).toBeNull();
    expect(p({ items: [] })?.nextCursor).toBeNull();
    expect(p({})).toBeUndefined();
    expect(p("x")).toBeUndefined();
    expect(items(obj<{ id: string }>({ id: str }))({ items: [{ id: "z" }] })).toEqual([
      { id: "z" },
    ]);
  });
});
