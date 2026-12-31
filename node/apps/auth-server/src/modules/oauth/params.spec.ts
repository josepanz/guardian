import { OAuthError } from "../../common/oauth/oauth-error";
import type { Client } from "@prisma/client";
import { MAX_REPEATED_VALUES, OAuthParams, isSubset, parseScopes } from "./params";
import { resolveAudiences } from "./resolve";

const codeOf = (fn: () => unknown): string | undefined => {
  try {
    fn();
  } catch (e) {
    return e instanceof OAuthError ? `${e.oauthCode}:${e.reason}` : "otro";
  }
  return undefined;
};

describe("OAuthParams", () => {
  it("lee cadenas y descarta vacías", () => {
    const p = OAuthParams.from({ a: "1", b: "" });
    expect(p.get("a")).toBe("1");
    expect(p.has("b")).toBe(false);
    expect(p.toRecord()).toEqual({ a: "1" });
  });

  it("rechaza parámetros repetidos, anidados o no textuales sin reflejar el valor", () => {
    for (const raw of [{ a: ["1", "2"] }, { a: { x: 1 } }, { a: 5 }, "texto", ["x"]]) {
      expect(() => OAuthParams.from(raw)).toThrow(OAuthError);
    }
    try {
      OAuthParams.from({ secreto: ["valor-secreto"] });
    } catch (e) {
      expect(JSON.stringify(e)).not.toContain("valor-secreto");
    }
  });

  it("require falla con invalid_request si falta", () => {
    try {
      OAuthParams.from({}).require("code");
      throw new Error("debía fallar");
    } catch (e) {
      expect(e).toBeInstanceOf(OAuthError);
      expect((e as OAuthError).oauthCode).toBe("invalid_request");
    }
  });

  it("parseScopes y isSubset", () => {
    expect(parseScopes(" openid  email openid ")).toEqual(["openid", "email"]);
    expect(isSubset(["a"], ["a", "b"])).toBe(true);
    expect(isSubset(["c"], ["a", "b"])).toBe(false);
  });

  describe("parámetros repetibles (solo los indicados)", () => {
    it("acepta repetidos solo en los nombres de `repeatable`; el resto sigue rechazado", () => {
      const p = OAuthParams.from(
        { audience: ["a", "b"], resource: "r" },
        { repeatable: ["audience", "resource"] },
      );
      expect(p.getAll("audience")).toEqual(["a", "b"]);
      expect(p.getAll("resource")).toEqual(["r"]);
      expect(p.getAll("nada")).toEqual([]);
      expect(p.has("audience")).toBe(true);
      // `get` sobre un repetido falla cerrado: quien acepta varios usa getAll
      expect(codeOf(() => p.get("audience"))).toBe("invalid_request:REPEATED_audience");
      expect(codeOf(() => p.toRecord())).toBe("invalid_request:REPEATED_PARAMS");
      expect(codeOf(() => OAuthParams.from({ audience: ["a", "b"] }))).toBe(
        "invalid_request:PARAM_NOT_SCALAR",
      );
      expect(
        codeOf(() => OAuthParams.from({ scope: ["a", "b"] }, { repeatable: ["audience"] })),
      ).toBe("invalid_request:PARAM_NOT_SCALAR");
    });

    it("valores no vacíos, distintos, textuales y con tope", () => {
      const opts = { repeatable: ["audience"] };
      const many = Array.from({ length: MAX_REPEATED_VALUES + 1 }, (_, i) => `a${String(i)}`);
      expect(codeOf(() => OAuthParams.from({ audience: many }, opts))).toBe(
        "invalid_request:PARAM_TOO_MANY_VALUES",
      );
      expect(codeOf(() => OAuthParams.from({ audience: ["a", "a"] }, opts))).toBe(
        "invalid_request:PARAM_DUPLICATE_VALUE",
      );
      expect(codeOf(() => OAuthParams.from({ audience: ["a", ""] }, opts))).toBe(
        "invalid_request:PARAM_EMPTY_VALUE",
      );
      expect(codeOf(() => OAuthParams.from({ audience: ["a", { x: 1 }] }, opts))).toBe(
        "invalid_request:PARAM_NOT_SCALAR",
      );
    });
  });

  describe("resolveAudiences (token-exchange)", () => {
    const client = { audiences: ["https://a.example.com", "https://b.example.com"] } as Client;
    const opts = { repeatable: ["audience", "resource"] };
    const resolve = (raw: Record<string, unknown>) =>
      resolveAudiences(client, OAuthParams.from(raw, opts));

    it("unión de audience y resource, todas registradas; sin pedido, las del cliente", () => {
      expect(resolve({ audience: ["https://a.example.com", "https://b.example.com"] })).toEqual([
        "https://a.example.com",
        "https://b.example.com",
      ]);
      expect(
        resolve({ resource: "https://b.example.com", audience: "https://a.example.com" }),
      ).toEqual(["https://b.example.com", "https://a.example.com"]);
      expect(resolve({})).toEqual(client.audiences);
    });

    it("todo o nada, sin duplicados entre parámetros y con tope total", () => {
      expect(
        codeOf(() => resolve({ audience: ["https://a.example.com", "https://evil.example.com"] })),
      ).toBe("invalid_target:AUDIENCE_NOT_REGISTERED");
      expect(
        codeOf(() =>
          resolve({ audience: "https://a.example.com", resource: "https://a.example.com" }),
        ),
      ).toBe("invalid_request:DUPLICATE_TARGET");
      const six = (p: string) => Array.from({ length: 6 }, (_, i) => `${p}${String(i)}`);
      expect(codeOf(() => resolve({ audience: six("a"), resource: six("r") }))).toBe(
        "invalid_request:TOO_MANY_TARGETS",
      );
    });
  });
});
