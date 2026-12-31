import { describe, expect, it } from "vitest";
import { WIDGET_LOCALES, baseLanguage, resolveLocale, t } from "./i18n";

describe("i18n del widget", () => {
  it("soporta es, en y pt, y cae a inglés con un idioma desconocido", () => {
    expect([...WIDGET_LOCALES].sort()).toEqual(["en", "es", "pt"]);
    expect(t("es", "done")).toBe("Verificación completa");
    expect(t("pt-BR", "retry")).toBe("Tentar novamente");
    expect(t("PT", "submit")).toBe("Verificar");
    expect(t("fr", "submit")).toBe("Verify");
  });

  it("textos de los estados verificando y completo en los tres idiomas", () => {
    expect(t("es", "verifying")).toBe("Verificando que no seas un robot");
    expect(t("en", "verifying")).toBe("Verifying you are human");
    expect(t("pt", "verifying")).toBe("Verificando que você não é um robô");
    expect(t("en", "done")).toBe("Verification complete");
    expect(t("pt", "done")).toBe("Verificação concluída");
  });

  it("baseLanguage normaliza etiquetas BCP 47 al idioma base y descarta lo inválido", () => {
    expect(baseLanguage("es-PY")).toBe("es");
    expect(baseLanguage("pt_BR")).toBe("pt");
    expect(baseLanguage("EN")).toBe("en");
    expect(baseLanguage("zh-Hant-TW")).toBe("zh");
    expect(baseLanguage("fil")).toBeUndefined();
    expect(baseLanguage("es-")).toBeUndefined();
    expect(baseLanguage("")).toBeUndefined();
    expect(baseLanguage(42)).toBeUndefined();
  });

  it("resolveLocale toma el primer idioma soportado (pedido -> sitio -> inglés)", () => {
    expect(resolveLocale("es-PY", "pt")).toBe("es");
    expect(resolveLocale("fr", "pt")).toBe("pt");
    expect(resolveLocale(undefined, "es")).toBe("es");
    expect(resolveLocale("fr", "de")).toBe("en");
  });
});
