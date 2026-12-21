// Sincronía guía <-> ejemplos: cada bloque de docs/guide cuya primera línea es un comentario
// `// archivo: docs/examples/no-libs/...` (o `# archivo: ...`) debe ser un fragmento LITERAL del archivo real
// (salvo la sangría, que prettier cambia en los bloques ts).
// Así los fragmentos de la guía (Go, Python, Java, C#, Dart, ts nocheck) no se desincronizan de los
// proyectos que la CI compila (workflow docs-snippets).
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = join(here, "..", "..", "..");
const guideDir = join(repoRoot, "docs", "guide");

interface Marked {
  readonly guide: string;
  readonly line: number;
  readonly lang: string;
  readonly path: string;
  readonly body: string;
}

/** Extrae los bloques con marcador `archivo:` de un markdown. */
export function extractMarked(guide: string, text: string): Marked[] {
  const out: Marked[] = [];
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i += 1) {
    const open = /^```(\S+)(?:\s.*)?$/.exec(lines[i] ?? "");
    if (open === null) continue;
    const body: string[] = [];
    let j = i + 1;
    while (j < lines.length && !/^```\s*$/.test(lines[j] ?? "")) {
      body.push(lines[j] ?? "");
      j += 1;
    }
    const marker = /^(?:\/\/|#) archivo: (\S+)$/.exec(body[0] ?? "");
    if (marker?.[1] !== undefined) {
      out.push({
        guide,
        line: i + 1,
        lang: open[1] ?? "",
        path: marker[1],
        body: body.slice(1).join("\n"),
      });
    }
    i = j;
  }
  return out;
}

/** Compara sin sangría (prettier re-indenta los bloques ts del markdown) y sin diferencias de fin de línea. */
function normalize(text: string): string {
  return text
    .replaceAll("\r\n", "\n")
    .split("\n")
    .map((l) => l.trim())
    .join("\n");
}

describe("guía <-> docs/examples/no-libs", () => {
  const blocks = readdirSync(guideDir)
    .filter((f) => f.endsWith(".md"))
    .flatMap((f) => extractMarked(f, readFileSync(join(guideDir, f), "utf8")));

  it("la guía marca al menos un fragmento por lenguaje", () => {
    const langs = new Set(blocks.map((b) => b.lang));
    for (const l of ["ts", "java", "go", "python", "csharp", "dart"]) expect(langs).toContain(l);
  });

  it.each(blocks.map((b) => [`${b.guide}:${String(b.line)} -> ${b.path}`, b] as const))(
    "%s es un fragmento literal del archivo",
    (_name, b) => {
      expect(b.path.startsWith("docs/examples/no-libs/")).toBe(true);
      const file = join(repoRoot, b.path);
      expect(existsSync(file)).toBe(true);
      const real = normalize(readFileSync(file, "utf8"));
      expect(b.body.trim().length).toBeGreaterThan(0);
      expect(real).toContain(normalize(b.body));
    },
  );
});
