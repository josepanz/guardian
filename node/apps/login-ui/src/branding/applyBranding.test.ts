import { describe, expect, it } from "vitest";
import { applyBranding, safeHttpsUrl, textOverrides } from "./applyBranding";

const palette = (primary: string) => ({
  primary,
  accent: "#0f766e",
  bg: "#ffffff",
  surface: "#f5f5f5",
  text: "#111111",
  muted: "#444444",
  danger: "#b91c1c",
});

describe("applyBranding (login-ui)", () => {
  it("aplica colores hex con CSSOM y descarta valores inválidos", () => {
    const root = document.createElement("div");
    applyBranding(root, { primaryColor: "#112233", accentColor: "red; background:url(x)" });
    expect(root.style.getPropertyValue("--gd-primary")).toBe("#112233");
    expect(root.style.getPropertyValue("--gd-accent")).toBe("");
  });

  it("modo oscuro auto, favicon y fuente solo de orígenes permitidos", () => {
    document.head.innerHTML = "";
    const root = document.documentElement;
    const doc = {
      colorScheme: "auto" as const,
      palette: { light: palette("#112233"), dark: palette("#99aaff") },
      faviconUrl: "https://cdn.example.com/f.ico",
      fontCssUrl: "https://fonts.example.com/css?family=Inter",
    };
    expect(applyBranding(root, doc, { prefersDark: true })).toBe("dark");
    expect(root.style.getPropertyValue("--gd-primary")).toBe("#99aaff");
    expect(document.head.querySelector("link[rel=icon]")).not.toBeNull();
    expect(document.head.querySelector("link[rel=stylesheet]")).toBeNull();
    applyBranding(root, doc, { fontOrigins: ["https://fonts.example.com"], prefersDark: false });
    expect(root.style.getPropertyValue("--gd-primary")).toBe("#112233");
    expect(document.head.querySelector("link[rel=stylesheet]")?.getAttribute("href")).toBe(
      doc.fontCssUrl,
    );
  });

  it("solo acepta logos https", () => {
    expect(safeHttpsUrl("https://cdn.example.com/l.svg")).toBe("https://cdn.example.com/l.svg");
    for (const bad of [
      "http://cdn.example.com/l.svg",
      "javascript:alert(1)",
      "data:image/svg+xml,<svg/>",
      "no es url",
    ]) {
      expect(safeHttpsUrl(bad)).toBeUndefined();
    }
  });

  it("textos del tenant: solo claves conocidas y del idioma actual", () => {
    const texts = {
      es: { loginTitle: "Hola", otra: "x", footer: "Pie" },
      en: { loginTitle: "Hi" },
    };
    expect(textOverrides(texts, "es")).toEqual({ "login.title": "Hola", "footer.default": "Pie" });
    expect(textOverrides(texts, "en")).toEqual({ "login.title": "Hi" });
    expect(textOverrides(undefined, "es")).toEqual({});
  });
});
