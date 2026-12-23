import { parseUiLocale, readAuthorizeParams } from "./authorize-request.service";

describe("parseUiLocale (OIDC ui_locales)", () => {
  it("elige el primer idioma soportado por orden de preferencia", () => {
    expect(parseUiLocale("fr pt-BR en")).toBe("pt");
    expect(parseUiLocale("EN-us es")).toBe("en");
    expect(parseUiLocale("es_AR")).toBe("es");
  });

  it("devuelve null sin idioma soportado, vacío, ausente o desmesurado", () => {
    expect(parseUiLocale(undefined)).toBeNull();
    expect(parseUiLocale("")).toBeNull();
    expect(parseUiLocale("fr de ja")).toBeNull();
    expect(parseUiLocale("english")).toBeNull();
    expect(parseUiLocale(`${"x ".repeat(200)}en`)).toBeNull();
  });

  it("al leer parámetros guardados revalida contra la lista cerrada", () => {
    const base = { redirectUri: "https://a.example.com/cb", scope: "openid", codeChallenge: "c" };
    expect(readAuthorizeParams({ ...base, uiLocale: "pt" }).uiLocale).toBe("pt");
    expect(readAuthorizeParams({ ...base, uiLocale: "zz" }).uiLocale).toBeNull();
    expect(readAuthorizeParams(base).uiLocale).toBeNull();
  });
});
