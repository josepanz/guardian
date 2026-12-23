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
  ])("el código de producción no usa %s", (name, pattern) => {
    for (const [file, code] of Object.entries(sources)) {
      // Única excepción: la preferencia de idioma (clave acotada, ver el test siguiente).
      if (name === "almacenamiento del navegador" && file === "./i18n/preference.ts") continue;
      // `api/client.ts` documenta en comentarios lo que NO hace; se revisa solo código ejecutable.
      const executable = code.replace(/\/\/.*$/gm, "").replace(/\/\*[\s\S]*?\*\//g, "");
      expect(executable, file).not.toMatch(pattern);
    }
  });

  it("solo i18n/preference.ts toca el almacenamiento y únicamente con la clave de idioma", () => {
    const executable = (code: string): string =>
      code.replace(/\/\/.*$/gm, "").replace(/\/\*[\s\S]*?\*\//g, "");
    const users = Object.entries(sources)
      .filter(([, code]) => /\b(localStorage|sessionStorage|indexedDB)\b/.test(executable(code)))
      .map(([file]) => file);
    expect(users).toEqual(["./i18n/preference.ts"]);
    const code = executable(String(sources["./i18n/preference.ts"]));
    expect(code).not.toMatch(/sessionStorage|indexedDB/);
    expect(code.match(/localStorage\.(get|set)Item\(([^,)]+)/g)).toEqual([
      "localStorage.getItem(LANG_STORAGE_KEY",
      "localStorage.setItem(LANG_STORAGE_KEY",
    ]);
    expect(code).toContain('LANG_STORAGE_KEY = "guardian.lang"');
  });

  it("index.html no tiene scripts ni estilos en línea", () => {
    expect(indexHtml).not.toMatch(/<script(?![^>]*\ssrc=)[^>]*>/);
    expect(indexHtml).not.toMatch(/<style[\s>]/);
    expect(indexHtml).not.toMatch(/\sstyle=/);
    expect(indexHtml).not.toMatch(/\son[a-z]+=/);
  });
});
