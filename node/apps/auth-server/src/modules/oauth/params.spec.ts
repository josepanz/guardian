import { OAuthError } from "../../common/oauth/oauth-error";
import { OAuthParams, isSubset, parseScopes } from "./params";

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
});
