import { describe, expect, it } from "vitest";
import { renderEmailHtml } from "./email-html";

const tokens = {
  logoUrl: "https://cdn.example.com/logo.png",
  radius: 12,
  palette: {
    light: {
      primary: "#112233",
      accent: "#0f766e",
      bg: "#eeeeee",
      surface: "#ffffff",
      text: "#111111",
      muted: "#444444",
      danger: "#b91c1c",
    },
  },
} as const;

describe("renderEmailHtml (screens.email)", () => {
  it("aplica logo, colores y radio del tenant con estilos en línea", () => {
    const html = renderEmailHtml({ subject: "Hola", body: "Cuerpo", header: "Encabezado", tokens });
    expect(html).toContain('src="https://cdn.example.com/logo.png"');
    expect(html).toContain("background:#eeeeee");
    expect(html).toContain("border-radius:12px");
    expect(html).toContain("color:#112233");
    expect(html).toContain("Encabezado");
  });

  it("escapa los textos del tenant y el asunto; no admite HTML", () => {
    const html = renderEmailHtml({
      subject: `<script>x</script>`,
      body: "ok",
      header: `<img src=x onerror="a()">`,
      footer: `Pie & "comillas" <b>`,
    });
    expect(html).not.toContain("<script>");
    expect(html).not.toContain("<img src=x");
    expect(html).toContain("&lt;img src=x onerror=&quot;a()&quot;&gt;");
    expect(html).toContain("Pie &amp; &quot;comillas&quot; &lt;b&gt;");
  });

  it("convierte en enlace solo URL https del cuerpo y deja fuera la puntuación final", () => {
    const html = renderEmailHtml({
      subject: "s",
      body: "Abre https://auth.example.com/reset?t=1&u=2. Gracias",
    });
    expect(html).toContain('<a href="https://auth.example.com/reset?t=1&amp;u=2"');
    expect(html).toContain("</a>. Gracias");
    expect(
      renderEmailHtml({ subject: "s", body: "javascript:alert(1) http://x.example" }),
    ).not.toContain("<a ");
  });

  it("ignora tokens inválidos y cae a los valores por defecto", () => {
    const html = renderEmailHtml({
      subject: "s",
      body: "b",
      tokens: {
        logoUrl: "javascript:alert(1)",
        palette: { light: { ...tokens.palette.light, bg: "red; background:url(x)" } },
      },
    });
    expect(html).not.toContain("javascript:");
    expect(html).not.toContain("url(x)");
    expect(html).toContain("background:#f4f6fa");
  });
});
