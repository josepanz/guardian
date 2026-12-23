// Atributos extensibles de la persona (oleada 22) en la sesión del BFF.
import { describe, expect, it } from "vitest";
import { attributeLabel, sessionAttributes } from "./attributes.js";
import type { SessionInfo } from "./provider.js";

const session = (attributes: unknown): SessionInfo => ({
  subject: "u1",
  permissions: [],
  attributes,
});

describe("sessionAttributes", () => {
  it("lee los campos self y sus valores tipados", () => {
    const a = sessionAttributes(
      session({
        fields: [
          {
            key: "pais",
            label: { es: "País", en: "Country" },
            type: "enum",
            required: true,
            options: ["py"],
          },
          { key: "tags", label: {}, type: "string_list" },
        ],
        values: { pais: "py", edad: 30, vip: true, tags: ["a"], malo: { x: 1 } },
      }),
    );
    expect(a.fields.map((f) => f.key)).toEqual(["pais", "tags"]);
    expect(a.fields[0]).toMatchObject({ required: true, options: ["py"] });
    expect({ ...a.values }).toEqual({ pais: "py", edad: 30, vip: true, tags: ["a"] });
  });

  it("sin atributos o con basura devuelve vacío y el objeto de valores no tiene prototipo", () => {
    for (const raw of [undefined, null, "x", [], { fields: 3, values: "y" }]) {
      const a = sessionAttributes(session(raw));
      expect(a.fields).toEqual([]);
      expect(Object.getPrototypeOf(a.values)).toBeNull();
    }
    const evil = sessionAttributes(
      session({
        fields: [{ key: "k", type: "objeto" }],
        values: JSON.parse('{"__proto__":{"p":1}}') as unknown,
      }),
    );
    expect(evil.fields).toEqual([]);
    expect(({} as Record<string, unknown>).p).toBeUndefined();
  });

  it("attributeLabel cae a español y a la clave", () => {
    const f = {
      key: "k",
      label: { es: "Clave" },
      type: "string",
      required: false,
      options: [],
    } as const;
    expect(attributeLabel(f, "en")).toBe("Clave");
    expect(attributeLabel({ ...f, label: {} }, "pt")).toBe("k");
  });
});
