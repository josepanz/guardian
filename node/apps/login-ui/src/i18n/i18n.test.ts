import { describe, expect, it } from "vitest";
import { DICTIONARIES, LANGS, detectLang, format, makeTranslate, type Messages } from "./index";

describe("i18n", () => {
  it("todos los idiomas definen exactamente las mismas claves y variables, sin vacíos", () => {
    expect([...LANGS]).toEqual(["es", "en", "pt"]);
    const es = Object.keys(DICTIONARIES.es).sort();
    const vars = (v: string): string[] =>
      [...v.matchAll(/\{(\w+)\}/g)].map((m) => m[1] ?? "").sort();
    for (const lang of LANGS) {
      expect(Object.keys(DICTIONARIES[lang]).sort()).toEqual(es);
      for (const [key, v] of Object.entries(DICTIONARIES[lang])) {
        expect(v.trim()).not.toBe("");
        expect(vars(v), `${lang}:${key}`).toEqual(vars(DICTIONARIES.es[key as keyof Messages]));
      }
    }
  });

  it("elige idioma: query > navegador > español", () => {
    expect(detectLang("?lang=en", "es-AR")).toBe("en");
    expect(detectLang("", "en-US")).toBe("en");
    expect(detectLang("", "fr-FR")).toBe("es");
    expect(detectLang("?lang=xx", undefined)).toBe("es");
    expect(detectLang("?lang=EN", "es")).toBe("en");
    expect(detectLang("?lang=pt", "es-AR")).toBe("pt");
    expect(detectLang("", "pt-BR")).toBe("pt");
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

describe("detectLang con preferencia guardada", () => {
  it("prioridad: query > preferencia guardada > navegador > español", () => {
    expect(detectLang("?lang=en", "es-AR", "pt")).toBe("en");
    expect(detectLang("", "es-AR", "pt")).toBe("pt");
    expect(detectLang("?lang=xx", "en-US", "pt")).toBe("pt");
    expect(detectLang("", "en-US", undefined)).toBe("en");
    expect(detectLang("", "fr", undefined)).toBe("es");
  });
});
