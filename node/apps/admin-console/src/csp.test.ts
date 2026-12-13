// CSP: la política como dato (`csp.ts`), la plantilla de nginx que dice lo mismo y el script de
// arranque que valida y compone los orígenes (`guardian-csp.envsh`, probado con `sh` real).
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { buildCsp, injectCustomCss } from "../csp";

const NGINX = resolve(import.meta.dirname, "../../../../deploy/docker/nginx");
const SCRIPT = resolve(NGINX, "guardian-csp.envsh");
const hasSh = spawnSync("sh", ["-c", "exit 0"]).status === 0;

function directives(csp: string): Map<string, string> {
  return new Map(
    csp.split(";").map((d) => {
      const [name = "", ...values] = d.trim().split(/\s+/);
      return [name, values.join(" ")] as const;
    }),
  );
}

describe("CSP de admin-console", () => {
  it("es estricta: sin unsafe-inline, unsafe-eval ni comodines", () => {
    const csp = buildCsp();
    expect(csp).not.toMatch(/unsafe-inline|unsafe-eval|unsafe-hashes/);
    expect(csp).not.toMatch(/\s\*(\s|;|$)/);
    expect(csp).toContain("default-src 'none'");
    expect(csp).toContain("script-src 'self'");
    expect(csp).toContain("style-src 'self'");
    expect(csp).toContain("object-src 'none'");
    expect(csp).toContain("base-uri 'none'");
  });

  it("img-src no acepta https: genérico; solo 'self', data: y orígenes configurados", () => {
    const d = directives(buildCsp({ img: ["https://cdn.example.com"] }));
    expect(d.get("img-src")).toBe("'self' data: https://cdn.example.com");
    expect(buildCsp()).not.toMatch(/\shttps:(\s|;|$)/);
  });

  it("suma los orígenes de fuente y estilo", () => {
    const d = directives(
      buildCsp({ font: ["https://f.example.com"], style: ["https://s.example.com"] }),
    );
    expect(d.get("font-src")).toBe("'self' https://f.example.com");
    expect(d.get("style-src")).toBe("'self' https://s.example.com");
  });

  it("custom.css se agrega al final del head (después del CSS del bundle)", () => {
    const html = '<html><head><link rel="stylesheet" href="/assets/a.css" /></head></html>';
    const out = injectCustomCss(html);
    expect(out.indexOf("/assets/a.css")).toBeLessThan(out.indexOf("/theme/custom.css"));
    expect(out).toContain('<link rel="stylesheet" href="/theme/custom.css" />');
  });
});

describe("plantilla de nginx", () => {
  const template = readFileSync(resolve(NGINX, "security-headers.conf.template"), "utf8");
  const line = /add_header Content-Security-Policy "([^"]+)"/.exec(template)?.[1] ?? "";

  it("dice lo mismo que csp.ts con los valores por defecto del contenedor", () => {
    const rendered = line
      .replace("${GUARDIAN_CSP_STYLE_SRC}", "'self'")
      .replace("${GUARDIAN_CSP_IMG_SRC}", "'self' data:")
      .replace("${GUARDIAN_CSP_FONT_SRC}", "'self'")
      .replace("${GUARDIAN_CSP_FRAME_SRC}", "'none'");
    const nginx = directives(rendered);
    nginx.delete("frame-ancestors");
    expect(nginx).toEqual(directives(buildCsp()));
    expect(line).toContain("frame-ancestors 'none'");
  });

  it("la imagen Docker fija el frame-src de esta app", () => {
    const dockerfile = readFileSync(resolve(NGINX, "../admin-console.Dockerfile"), "utf8");
    expect(dockerfile).toContain(`GUARDIAN_CSP_FRAME_SRC="'none'"`);
  });

  it("no hay https: genérico ni comodines", () => {
    expect(template).not.toMatch(/\shttps:[\s;"]/);
    expect(template).not.toMatch(/unsafe-/);
  });
});

describe.skipIf(!hasSh)("guardian-csp.envsh (validación de orígenes)", () => {
  function run(env: Record<string, string>): { status: number | null; out: string; err: string } {
    const r = spawnSync(
      "sh",
      [
        "-c",
        '. "$1"; printf "%s\\n%s\\n%s\\n%s" "$GUARDIAN_CSP_FONT_SRC" "$GUARDIAN_CSP_STYLE_SRC" "$GUARDIAN_CSP_IMG_SRC" "$GUARDIAN_THEME_FONT_ORIGINS_JSON"',
        "sh",
        SCRIPT,
      ],
      { env: { PATH: process.env.PATH ?? "", ...env }, encoding: "utf8" },
    );
    return { status: r.status, out: r.stdout, err: r.stderr };
  }

  it("sin variables deja solo 'self' (y data: en imágenes)", () => {
    const { status, out } = run({});
    expect(status).toBe(0);
    expect(out.split("\n")).toEqual(["'self'", "'self'", "'self' data:", "[]"]);
  });

  it("compone las listas y publica los orígenes de estilo en JSON", () => {
    const { status, out } = run({
      GUARDIAN_CSP_FONT_ORIGINS: "https://fonts.example.com https://f2.example.com:8443",
      GUARDIAN_CSP_STYLE_ORIGINS: "https://css.example.com",
      GUARDIAN_CSP_IMG_ORIGINS: "https://cdn.example.com",
    });
    expect(status).toBe(0);
    expect(out.split("\n")).toEqual([
      "'self' https://fonts.example.com https://f2.example.com:8443",
      "'self' https://css.example.com",
      "'self' data: https://cdn.example.com",
      '["https://css.example.com"]',
    ]);
  });

  it.each([
    "http://cdn.example.com",
    "https:",
    "https://*.example.com",
    "*",
    "https://cdn.example.com/ruta",
    "https://cdn.example.com; script-src *",
    "data:",
    "'unsafe-inline'",
    "cdn.example.com",
    "https://a.example.com https://",
    "https://exa mple.com;x",
  ])("rechaza el origen %j y no arranca", (bad) => {
    for (const name of [
      "GUARDIAN_CSP_FONT_ORIGINS",
      "GUARDIAN_CSP_STYLE_ORIGINS",
      "GUARDIAN_CSP_IMG_ORIGINS",
    ]) {
      const { status, err } = run({ [name]: bad });
      expect(status, `${name}=${bad}`).not.toBe(0);
      expect(err).toContain(name);
    }
  });

  it("limita la cantidad de orígenes", () => {
    const many = Array.from({ length: 21 }, (_, i) => `https://h${String(i)}.example.com`).join(
      " ",
    );
    expect(run({ GUARDIAN_CSP_IMG_ORIGINS: many }).status).not.toBe(0);
  });
});
