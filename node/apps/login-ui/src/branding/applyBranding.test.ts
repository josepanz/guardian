import { describe, expect, it } from "vitest";
import { applyColors, safeLogoUrl, textOverrides } from "./applyBranding";

describe("applyBranding", () => {
  it("aplica colores hex con CSSOM y descarta valores inválidos", () => {
    const root = document.createElement("div");
    applyColors(root, {
      slug: "d",
      name: "D",
      primaryColor: "#112233",
      accentColor: "red; background:url(x)",
    });
    expect(root.style.getPropertyValue("--gd-primary")).toBe("#112233");
    expect(root.style.getPropertyValue("--gd-accent")).toBe("");
  });

  it("solo acepta logos https", () => {
    const b = (logoUrl: string) => ({ slug: "d", name: "D", logoUrl });
    expect(safeLogoUrl(b("https://cdn.example.com/l.svg"))).toBe("https://cdn.example.com/l.svg");
    for (const bad of [
      "http://cdn.example.com/l.svg",
      "javascript:alert(1)",
      "data:image/svg+xml,<svg/>",
      "no es url",
    ]) {
      expect(safeLogoUrl(b(bad))).toBeUndefined();
    }
    expect(safeLogoUrl({ slug: "d", name: "D" })).toBeUndefined();
  });

  it("textos del tenant: solo claves conocidas y del idioma actual", () => {
    const branding = {
      slug: "d",
      name: "D",
      texts: { es: { loginTitle: "Hola", otra: "x", footer: "Pie" }, en: { loginTitle: "Hi" } },
    };
    expect(textOverrides(branding, "es")).toEqual({
      "login.title": "Hola",
      "footer.default": "Pie",
    });
    expect(textOverrides(branding, "en")).toEqual({ "login.title": "Hi" });
    expect(textOverrides({ slug: "d", name: "D" }, "es")).toEqual({});
  });
});
