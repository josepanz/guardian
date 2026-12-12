import { describe, expect, it } from "vitest";
import { DICTIONARIES, detectLang, format, makeTranslate } from "./index";

describe("i18n", () => {
  it("es y en definen exactamente las mismas claves y ninguna está vacía", () => {
    const es = Object.keys(DICTIONARIES.es).sort();
    expect(Object.keys(DICTIONARIES.en).sort()).toEqual(es);
    for (const lang of ["es", "en"] as const) {
      for (const v of Object.values(DICTIONARIES[lang])) expect(v.trim()).not.toBe("");
    }
  });

  it("elige idioma: query > navegador > español", () => {
    expect(detectLang("?lang=en", "es-AR")).toBe("en");
    expect(detectLang("", "en-US")).toBe("en");
    expect(detectLang("", "fr-FR")).toBe("es");
    expect(detectLang("?lang=xx", undefined)).toBe("es");
    expect(detectLang("?lang=EN", "es")).toBe("en");
  });

  it("interpola {variables} y deja las desconocidas intactas", () => {
    expect(format("Hola {name}, {otra}", { name: "Ana" })).toBe("Hola Ana, {otra}");
  });

  it("los textos del tenant sobrescriben solo las claves indicadas", () => {
    const t = makeTranslate("es", { "login.title": "Bienvenida" });
    expect(t("login.title")).toBe("Bienvenida");
    expect(t("login.submit")).toBe("Ingresar");
  });
});
