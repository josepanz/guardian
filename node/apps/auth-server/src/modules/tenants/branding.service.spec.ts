import { projectBranding } from "./branding.service";

describe("projectBranding", () => {
  it("sin settings devuelve solo slug y nombre", () => {
    expect(projectBranding("demo", "Demo", null)).toEqual({ slug: "demo", name: "Demo" });
  });

  it("acepta colores hex, logo https y textos acotados por idioma", () => {
    const b = projectBranding("demo", "Demo", {
      secreto: "no-se-expone",
      branding: {
        logoUrl: "https://cdn.example.com/l.png",
        primaryColor: "#aabbcc",
        accentColor: "#001122",
        texts: { es: { loginTitle: "Hola", otro: "x" }, en: { footer: "f" } },
      },
    });
    expect(b).toEqual({
      slug: "demo",
      name: "Demo",
      logoUrl: "https://cdn.example.com/l.png",
      primaryColor: "#aabbcc",
      accentColor: "#001122",
      texts: { es: { loginTitle: "Hola" }, en: { footer: "f" } },
    });
  });

  it("descarta logo no https, colores inválidos (inyección de CSS) y textos largos", () => {
    const b = projectBranding("demo", "Demo", {
      branding: {
        logoUrl: "javascript:alert(1)",
        primaryColor: "red; background:url(x)",
        accentColor: "#12",
        texts: { es: { loginTitle: "x".repeat(201) }, "es-AR": { loginTitle: "x" } },
      },
    });
    expect(b).toEqual({ slug: "demo", name: "Demo" });
    expect(
      projectBranding("a", "b", { branding: { logoUrl: 'https://x.example.com/"onerror=' } }),
    ).not.toHaveProperty("logoUrl");
  });
});
