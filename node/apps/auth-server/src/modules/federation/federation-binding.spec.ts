import {
  FEDERATION_COOKIE_PATH,
  bindingCookieName,
  bindingMatches,
  serializeBindingCookie,
} from "./federation-binding";

describe("federation-binding", () => {
  it("el nombre de la cookie sale del hash del state y es un token válido de cookie", () => {
    const name = bindingCookieName("Abc_def-GHIjkl0123456789");
    expect(name).toBe("__Secure-gd_fed_Abc_def-GHIj");
    expect(name).toMatch(/^[\w-]+$/);
  });

  it("serializa con HttpOnly, Secure, SameSite=None, Path acotado, Max-Age y sin Domain", () => {
    const c = serializeBindingCookie("__Secure-gd_fed_x", "valor", 600);
    expect(c).toBe(
      `__Secure-gd_fed_x=valor; Path=${FEDERATION_COOKIE_PATH}; Max-Age=600; Secure; HttpOnly; SameSite=None`,
    );
    expect(c).not.toContain("Domain");
  });

  it("borrar: valor vacío y Max-Age=0", () => {
    expect(serializeBindingCookie("n", "", 0)).toContain(
      "n=; Path=/v1/federation/callback; Max-Age=0",
    );
  });

  it("bindingMatches: acepta cualquiera de los hashes posibles y rechaza vacío, distinto o de otro largo", () => {
    expect(bindingMatches("hash-ok", ["otro", "hash-ok"])).toBe(true);
    expect(bindingMatches("hash-ok", [])).toBe(false);
    expect(bindingMatches("hash-ok", ["hash-no"])).toBe(false);
    expect(bindingMatches("hash-ok", ["hash-ok-largo"])).toBe(false);
    expect(bindingMatches("hash-ok", [""])).toBe(false);
  });
});
