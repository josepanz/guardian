// Atributos extensibles del token (oleada 22): el paquete reexporta el acceso tipado de core.
import { describe, expect, it } from "vitest";
import {
  ATTRIBUTES_CLAIM,
  attributeAs,
  principalAttributes,
  type Principal,
  type PrincipalAttributes,
} from "./index.js";

const principal = (ext: unknown): Principal => ({
  kind: "user",
  credentialType: "bearer",
  subject: "u1",
  scopes: ["profile"],
  permissions: [],
  claims: { sub: "u1", ext },
});

describe("atributos del principal", () => {
  it("se leen tipados desde el claim ext", () => {
    const a: PrincipalAttributes = principalAttributes(principal({ dept: "ventas", level: 2 }));
    expect(ATTRIBUTES_CLAIM).toBe("ext");
    expect(attributeAs.string(a, "dept")).toBe("ventas");
    expect(attributeAs.number(a, "level")).toBe(2);
    expect(attributeAs.string(a, "level")).toBeUndefined();
  });

  it("un token sin ext da un objeto vacío y un valor anidado se descarta", () => {
    expect(Object.keys(principalAttributes(principal(undefined)))).toEqual([]);
    expect(Object.keys(principalAttributes(principal({ a: { b: 1 } })))).toEqual([]);
  });
});
