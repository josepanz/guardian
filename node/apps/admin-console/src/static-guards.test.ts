// Guardas estáticas sobre el código fuente: sin tokens en JS (almacenamiento, cookies), sin HTML
// inyectado ni evaluación dinámica, y el HTML base sin scripts ni estilos en línea.
import { describe, expect, it } from "vitest";
import indexHtml from "../index.html?raw";
import { buildCsp } from "../csp";

const sources = import.meta.glob(
  [
    "./**/*.{ts,tsx}",
    "!./**/*.test.{ts,tsx}",
    "!./test/**",
    "!./pages/oauth-grants.ts",
    "!./i18n/storage.ts",
    "!./tour/tour-storage.ts",
  ],
  {
    query: "?raw",
    import: "default",
    eager: true,
  },
);

// Los ÚNICOS módulos que tocan el almacenamiento del navegador (el idioma y los flags de tutorial).
const storageModules = import.meta.glob(["./i18n/storage.ts", "./tour/tour-storage.ts"], {
  query: "?raw",
  import: "default",
  eager: true,
});

describe("guardas estáticas", () => {
  it("el almacenamiento del navegador solo lo usan módulos exceptuados y acotados", () => {
    expect(Object.keys(storageModules).sort()).toEqual([
      "./i18n/storage.ts",
      "./tour/tour-storage.ts",
    ]);
    const tours = String(storageModules["./tour/tour-storage.ts"]);
    // Clave versionada y solo flags booleanos (nada de tokens ni datos de sesión).
    expect(tours).toMatch(/TOUR_STORAGE_KEY = "gd-admin-tours:v\d+"/);
    expect(tours).toMatch(/value === true/);
    expect(tours).not.toMatch(/sessionStorage|indexedDB|document\.cookie/);
    expect(tours.match(/localStorage\.\w+/g)?.sort()).toEqual([
      "localStorage.getItem",
      "localStorage.setItem",
    ]);
  });

  it("hay código fuente que revisar", () => {
    expect(Object.keys(sources).length).toBeGreaterThan(20);
  });

  it.each([
    ["almacenamiento del navegador", /\b(localStorage|sessionStorage|indexedDB)\b/],
    ["lectura o escritura de cookies", /document\.cookie/],
    ["HTML inyectado", /dangerouslySetInnerHTML|\.innerHTML\s*=|insertAdjacentHTML/],
    ["evaluación dinámica", /\beval\s*\(|new Function\s*\(/],
    ["console", /\bconsole\./],
    ["atributo style en línea", /\bstyle=\{/],
    ["tokens en el código", /access_token|refresh_token|id_token|client_secret|authorization_code/],
    ["cabecera Authorization armada a mano", /Authorization/],
  ])("el código de producción no usa %s", (_name, pattern) => {
    for (const [file, code] of Object.entries(sources)) {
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

  it("la CSP es estricta: solo 'self', sin unsafe-inline ni unsafe-eval, sin frames", () => {
    const csp = buildCsp();
    expect(csp).toContain("script-src 'self'");
    expect(csp).toContain("frame-src 'none'");
    expect(csp).toContain("object-src 'none'");
    expect(csp).not.toMatch(/unsafe-inline|unsafe-eval|\*/);
  });
});

import { readFileSync } from "node:fs";
import { join } from "node:path";

describe("estilos", () => {
  const css = readFileSync(join(process.cwd(), "src", "styles.css"), "utf8");
  it("el marco declara sus filas: en una pantalla corta la barra superior no se estira", () => {
    const shell = /\.gd-shell\s*\{[^}]*\}/.exec(css)?.[0] ?? "";
    expect(shell).toMatch(/grid-template-rows:\s*auto 1fr/);
    expect(css).toMatch(/grid-template-rows:\s*auto auto 1fr/); // móvil: barra, menú y contenido
  });
});
