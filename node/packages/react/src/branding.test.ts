// applyBranding: tokens por CSSOM, modo oscuro, favicon, overrides por pantalla y fuente con allowlist.
import { beforeEach, describe, expect, it } from "vitest";
import {
  applyBranding,
  effectiveScheme,
  fontOriginAllowed,
  loadThemeConfig,
  parseBrandingTokens,
  resolveScreenTokens,
  type BrandingTokens,
} from "./index.js";

const light = {
  primary: "#112233",
  accent: "#0f766e",
  bg: "#ffffff",
  surface: "#f5f5f5",
  text: "#111111",
  muted: "#444444",
  danger: "#b91c1c",
};
const dark = { ...light, primary: "#99aaff", bg: "#101010", surface: "#1c1c1c", text: "#f0f0f0" };

const doc: BrandingTokens = {
  palette: { light, dark },
  radius: 12,
  spacing: 1.25,
  shadow: "md",
  buttonStyle: "outline",
  logoPosition: "left",
  fontFamily: "Inter, sans-serif",
  fontCssUrl: "https://fonts.example.com/css?family=Inter",
  faviconUrl: "https://cdn.example.com/f.ico",
  colorScheme: "auto",
  screens: { login: { radius: 0, palette: { light: { ...light, primary: "#aa0000" } } } },
};

let root: HTMLElement;
beforeEach(() => {
  document.head.innerHTML = "";
  root = document.createElement("div");
  document.body.append(root);
});

describe("applyBranding", () => {
  it("aplica todos los tokens por CSSOM y los marca para custom.css", () => {
    const scheme = applyBranding(root, doc, {
      prefersDark: false,
      fontOrigins: ["https://fonts.example.com"],
    });
    expect(scheme).toBe("light");
    const v = (n: string): string => root.style.getPropertyValue(`--gd-${n}`);
    expect(v("primary")).toBe("#112233");
    expect(v("bg")).toBe("#ffffff");
    expect(v("on-primary")).toBe("#ffffff");
    expect(v("radius")).toBe("12px");
    expect(v("spacing")).toBe("1.25");
    expect(v("shadow")).toContain("rgb(0 0 0");
    expect(v("font-family")).toBe("Inter, sans-serif");
    expect(root.dataset.gdScheme).toBe("light");
    expect(root.dataset.gdButton).toBe("outline");
    expect(root.dataset.gdLogo).toBe("left");
    expect(root.getAttribute("style")).not.toMatch(/url\(|expression/i);
  });

  it("auto sigue prefers-color-scheme y light/dark lo fuerzan", () => {
    expect(applyBranding(root, doc, { prefersDark: true })).toBe("dark");
    expect(root.style.getPropertyValue("--gd-primary")).toBe("#99aaff");
    expect(root.style.getPropertyValue("--gd-on-primary")).toBe("#111111");
    expect(applyBranding(root, { ...doc, colorScheme: "light" }, { prefersDark: true })).toBe(
      "light",
    );
    expect(effectiveScheme({ colorScheme: "dark" }, false)).toBe("dark");
  });

  it("los overrides por pantalla se mezclan sobre el global", () => {
    applyBranding(root, doc, { screen: "login", prefersDark: false });
    expect(root.style.getPropertyValue("--gd-radius")).toBe("0px");
    expect(root.style.getPropertyValue("--gd-primary")).toBe("#aa0000");
    expect(root.style.getPropertyValue("--gd-bg")).toBe("#ffffff");
    expect(resolveScreenTokens(doc, "mfa").radius).toBe(12);
  });

  it("favicon: solo https; reemplaza el anterior y se quita si desaparece", () => {
    applyBranding(root, doc, {});
    expect(document.head.querySelector("link[rel=icon]")?.getAttribute("href")).toBe(
      "https://cdn.example.com/f.ico",
    );
    applyBranding(root, { ...doc, faviconUrl: "http://cdn.example.com/f.ico" }, {});
    expect(document.head.querySelector("link[rel=icon]")).toBeNull();
  });

  it("la fuente solo se carga si su origen está permitido", () => {
    applyBranding(root, doc, {});
    expect(document.head.querySelector("link[rel=stylesheet]")).toBeNull();
    applyBranding(root, doc, { fontOrigins: ["https://otro.example.org"] });
    expect(document.head.querySelector("link[rel=stylesheet]")).toBeNull();
    applyBranding(root, doc, { fontOrigins: ["https://fonts.example.com"] });
    expect(document.head.querySelectorAll("link[rel=stylesheet]")).toHaveLength(1);
    applyBranding(root, doc, { fontOrigins: ["https://fonts.example.com"] });
    expect(document.head.querySelectorAll("link[rel=stylesheet]")).toHaveLength(1);
    expect(fontOriginAllowed("javascript:alert(1)", ["https://fonts.example.com"])).toBe(false);
  });

  it("con links=false solo toca variables, no el documento", () => {
    applyBranding(root, doc, { links: false, fontOrigins: ["https://fonts.example.com"] });
    expect(document.head.querySelector("link")).toBeNull();
    expect(root.style.getPropertyValue("--gd-radius")).toBe("12px");
  });

  it("descarta valores inválidos (inyección, rangos, familia con símbolos)", () => {
    const bad = parseBrandingTokens({
      palette: { light: { ...light, primary: "red; background:url(x)" } },
      radius: 99,
      spacing: 9,
      shadow: "huge",
      fontFamily: "a; background:url(x)",
      logoUrl: "javascript:alert(1)",
      colorScheme: "neon",
    });
    expect(bad).toEqual({});
    applyBranding(root, { radius: 99 });
    expect(root.style.getPropertyValue("--gd-radius")).toBe("");
  });

  it("un token ausente limpia la variable (vale el CSS por defecto)", () => {
    applyBranding(root, doc, { prefersDark: false });
    applyBranding(root, { colorScheme: "light" }, {});
    expect(root.style.getPropertyValue("--gd-primary")).toBe("");
    expect(root.style.getPropertyValue("--gd-radius")).toBe("");
  });

  it("compatibilidad: primaryColor y accentColor sin paleta", () => {
    applyBranding(root, { primaryColor: "#123456", accentColor: "#654321" }, {});
    expect(root.style.getPropertyValue("--gd-primary")).toBe("#123456");
    expect(root.style.getPropertyValue("--gd-accent")).toBe("#654321");
  });
});

describe("loadThemeConfig", () => {
  const reply = (body: unknown, status = 200): Promise<Response> =>
    Promise.resolve(new Response(JSON.stringify(body), { status }));
  it("lee solo orígenes https exactos", async () => {
    const cfg = await loadThemeConfig(() =>
      reply({
        fontOrigins: [
          "https://fonts.example.com",
          "http://x.example.com",
          "https://a.example.com/p",
          3,
        ],
      }),
    );
    expect(cfg.fontOrigins).toEqual(["https://fonts.example.com"]);
  });
  it("sin archivo o con error no permite nada", async () => {
    expect((await loadThemeConfig(() => reply({}, 404))).fontOrigins).toEqual([]);
    expect((await loadThemeConfig(() => Promise.reject(new Error("x")))).fontOrigins).toEqual([]);
  });
});
