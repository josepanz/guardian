// Guardas estáticas sobre el código fuente: sin tokens en JS (almacenamiento, cookies), sin HTML
// inyectado ni evaluación dinámica, y el HTML base sin scripts ni estilos en línea.
import { describe, expect, it } from "vitest";
import indexHtml from "../index.html?raw";

const sources = import.meta.glob(["./**/*.{ts,tsx}", "!./**/*.test.{ts,tsx}", "!./test/**"], {
  query: "?raw",
  import: "default",
  eager: true,
});

describe("guardas estáticas", () => {
  it("hay código fuente que revisar", () => {
    expect(Object.keys(sources).length).toBeGreaterThan(10);
  });

  it.each([
    ["almacenamiento del navegador", /\b(localStorage|sessionStorage|indexedDB)\b/],
    ["lectura o escritura de cookies", /document\.cookie/],
    ["HTML inyectado", /dangerouslySetInnerHTML|\.innerHTML\s*=|insertAdjacentHTML/],
    ["evaluación dinámica", /\beval\s*\(|new Function\s*\(/],
    ["console", /\bconsole\./],
    ["atributo style en línea", /\bstyle=\{/],
    ["tokens en el código", /access_token|refresh_token|id_token|client_secret|authorization_code/],
  ])("el código de producción no usa %s", (_name, pattern) => {
    for (const [file, code] of Object.entries(sources)) {
      // `api/client.ts` documenta en comentarios lo que NO hace; se revisa solo código ejecutable.
      const executable = code.replace(/\/\/.*$/gm, "").replace(/\/\*[\s\S]*?\*\//g, "");
      expect(executable, file).not.toMatch(pattern);
    }
  });

  it("index.html no tiene scripts ni estilos en línea", () => {
    expect(indexHtml).not.toMatch(/<script(?![^>]*\ssrc=)[^>]*>/);
    expect(indexHtml).not.toMatch(/<style[\s>]/);
    expect(indexHtml).not.toMatch(/\sstyle=/);
    expect(indexHtml).not.toMatch(/\son[a-z]+=/);
  });
});
