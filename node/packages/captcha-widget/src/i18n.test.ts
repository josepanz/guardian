import { describe, expect, it } from "vitest";
import { WIDGET_LOCALES, t } from "./i18n";

describe("i18n del widget", () => {
  it("soporta es, en y pt, y cae a inglés con un idioma desconocido", () => {
    expect([...WIDGET_LOCALES].sort()).toEqual(["en", "es", "pt"]);
    expect(t("es", "done")).toBe("Verificado");
    expect(t("pt-BR", "retry")).toBe("Tentar novamente");
    expect(t("PT", "submit")).toBe("Verificar");
    expect(t("fr", "submit")).toBe("Verify");
  });
});
