// docs-examples: extrae los bloques ```ts / ```tsx de docs/guide/*.md y los typechequea (tsc --noEmit)
// contra las librerías reales del workspace, tal como las vería un consumidor. Un snippet que ya no
// compila rompe la CI: la guía no puede quedar desactualizada respecto del código.
// Convención: cada bloque es autocontenido (con imports). Un fragmento que no compila solo no lleva
// ```ts sino ```ts nocheck, y queda fuera de la verificación.
import { spawnSync } from "node:child_process";
import { mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const here = dirname(fileURLToPath(import.meta.url));
const pkgDir = join(here, "..");
const guideDir = join(pkgDir, "..", "..", "docs", "guide");
const outDir = join(pkgDir, ".snippets");

interface Snippet {
  readonly file: string;
  readonly line: number;
  readonly ext: "ts" | "tsx";
  readonly code: string;
}

/** Extrae los bloques ts/tsx verificables de un markdown. */
export function extractSnippets(file: string, text: string): Snippet[] {
  const out: Snippet[] = [];
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i += 1) {
    const open = /^\s*```(ts|tsx)\b(.*)$/.exec(lines[i] ?? "");
    if (open === null) continue;
    const info = open[2] ?? "";
    const body: string[] = [];
    let j = i + 1;
    while (j < lines.length && !/^\s*```\s*$/.test(lines[j] ?? "")) {
      body.push(lines[j] ?? "");
      j += 1;
    }
    if (!/\bnocheck\b/.test(info)) {
      out.push({
        file,
        line: i + 1,
        ext: open[1] === "tsx" ? "tsx" : "ts",
        code: body.join("\n"),
      });
    }
    i = j;
  }
  return out;
}

describe("docs-examples: snippets TypeScript de docs/guide", () => {
  const files = readdirSync(guideDir).filter((f) => f.endsWith(".md"));
  const snippets = files.flatMap((f) =>
    extractSnippets(f, readFileSync(join(guideDir, f), "utf8")),
  );

  it("la guía tiene snippets verificables", () => {
    expect(snippets.length).toBeGreaterThan(10);
  });

  it("todos los snippets compilan contra las librerías reales", () => {
    rmSync(outDir, { recursive: true, force: true });
    mkdirSync(outDir, { recursive: true });
    const names = new Map<string, Snippet>();
    for (const s of snippets) {
      const name = `${s.file.replace(/\.md$/, "").replace(/[^a-z0-9]+/gi, "_")}_L${String(s.line)}.${s.ext}`;
      names.set(name, s);
      // `export {}` fuerza módulo: cada snippet es independiente y no comparte ámbito global.
      writeFileSync(join(outDir, name), `${s.code}\nexport {};\n`);
    }
    writeFileSync(
      join(outDir, "tsconfig.json"),
      JSON.stringify({
        extends: "../../tsconfig.base.json",
        compilerOptions: {
          noEmit: true,
          lib: ["ES2023", "DOM", "DOM.Iterable"],
          types: ["node"],
          jsx: "react-jsx",
          experimentalDecorators: true,
          emitDecoratorMetadata: true,
          // Los snippets son ejemplos de lectura: no se exige uso de todo lo importado.
          verbatimModuleSyntax: false,
          noUncheckedIndexedAccess: false,
        },
        include: ["*.ts", "*.tsx"],
      }),
    );
    const tsc = createRequire(import.meta.url).resolve("typescript/bin/tsc");
    const run = spawnSync(process.execPath, [tsc, "-p", join(outDir, "tsconfig.json")], {
      cwd: pkgDir,
      encoding: "utf8",
    });
    const report = `${run.stdout}${run.stderr}`
      .split("\n")
      .filter((l) => l.trim() !== "")
      .map((l) => {
        const m = /^([^(]+)\((\d+),(\d+)\)/.exec(l);
        const src = m?.[1] === undefined ? undefined : names.get(m[1].replace(/^.*[\\/]/, ""));
        return src === undefined
          ? l
          : `docs/guide/${src.file}:${String(src.line + Number(m?.[2] ?? 0))} ${l.replace(/^[^:]*: /, "")}`;
      });
    expect(report.join("\n")).toBe("");
    expect(run.status).toBe(0);
  });
});
