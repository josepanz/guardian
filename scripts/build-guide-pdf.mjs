#!/usr/bin/env node
// Genera docs/guide/guardian-guia-de-implementacion.pdf a partir de docs/guide/*.md.
//  - Capítulos en orden por prefijo numérico del nombre (00-, 01-, 04a-, 04b-, ..., 08-librerias-java.md si existe).
//  - markdown -> HTML con `marked`; Mermaid renderizado en Chromium (Playwright) antes de imprimir.
//  - Portada, índice con enlaces internos, numeración de páginas y estilos de impresión (A4).
//  - Sale con 1 si un diagrama Mermaid no se puede renderizar o si falta una dependencia.
// Uso: node scripts/build-guide-pdf.mjs [--out <ruta.pdf>]
// Dependencias (devDependencies de node/): marked, mermaid y @playwright/test (node/e2e). Navegador:
//   cd node/e2e && pnpm exec playwright install chromium
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import { dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
// Versión de la portada: GUIDE_VERSION o el último tag estable (vX.Y.Z, sin prereleases).
const guideVersion = (() => {
  if (process.env.GUIDE_VERSION) return process.env.GUIDE_VERSION;
  try {
    const tag = execFileSync(
      "git",
      ["describe", "--tags", "--abbrev=0", "--match", "v[0-9]*", "--exclude", "*-*"],
      { cwd: root, encoding: "utf8" },
    ).trim();
    return tag.replace(/^v/, "").replace(/\.0$/, "");
  } catch {
    return "";
  }
})();
const guideDir = resolve(root, "docs/guide");
const nodeDir = resolve(root, "node");
const argOut = process.argv.indexOf("--out");
const outPath =
  argOut > -1
    ? resolve(process.argv[argOut + 1] ?? "")
    : resolve(guideDir, "guardian-guia-de-implementacion.pdf");

const requireFromNode = createRequire(resolve(nodeDir, "package.json"));
const requireFromE2e = createRequire(resolve(nodeDir, "e2e/package.json"));
const load = (req, name) => import(pathToFileURL(req.resolve(name)).href).catch(fail);
const markedMod = await load(requireFromNode, "marked");
const marked = markedMod.marked ?? markedMod.default?.marked;
const playwright = await load(requireFromE2e, "@playwright/test");
const chromium = playwright.chromium ?? playwright.default?.chromium;
const mermaidJs = resolve(
  dirname(requireFromNode.resolve("mermaid/package.json")),
  "dist/mermaid.min.js",
);

function fail(err) {
  console.error(`build-guide-pdf: falta una dependencia (${String(err?.message ?? err)})`);
  process.exit(1);
}

const escapeHtml = (s) =>
  s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

function slugify(heading) {
  return heading
    .replace(/!?\[([^\]]*)\]\([^)]*\)/g, "$1")
    .replace(/[`*~]/g, "")
    .trim()
    .toLowerCase()
    .replace(/[^\p{L}\p{N}\p{M}_\- ]/gu, "")
    .replace(/ /g, "-");
}

// ---- capítulos ---------------------------------------------------------------------------------
const chapters = readdirSync(guideDir)
  .filter((f) => /^\d{2}[a-z]?-.*\.md$/.test(f))
  .sort((a, b) => a.localeCompare(b, "en"))
  .map((file) => ({ file, id: file.replace(/\.md$/, "") }));
if (chapters.length === 0) fail(new Error("docs/guide no tiene capítulos"));
const chapterByFile = new Map(chapters.map((c) => [c.file, c]));

const toc = [];

/** Reescribe los enlaces: entre capítulos y anclas internas pasan a anclas del PDF; el resto, a texto. */
function renderChapter(ch) {
  const slugCount = new Map();
  const renderer = new marked.Renderer();
  renderer.heading = function ({ tokens, depth }) {
    const inner = this.parser.parseInline(tokens);
    const plain = tokens.map((t) => t.raw ?? "").join("");
    const base = slugify(plain);
    const n = slugCount.get(base) ?? 0;
    slugCount.set(base, n + 1);
    const slug = n === 0 ? base : `${base}-${n}`;
    const id = `${ch.id}--${slug}`;
    if (depth <= 2) toc.push({ depth, id, text: plain.replace(/[`*]/g, "") });
    return `<h${depth} id="${id}">${inner}</h${depth}>\n`;
  };
  renderer.code = ({ text, lang }) => {
    const l = (lang ?? "").split(/\s+/)[0];
    if (l === "mermaid") return `<pre class="mermaid">${escapeHtml(text)}</pre>\n`;
    return `<pre><code class="lang-${escapeHtml(l)}">${escapeHtml(text)}</code></pre>\n`;
  };
  renderer.link = function ({ href, tokens }) {
    const inner = this.parser.parseInline(tokens);
    if (/^[a-z][a-z0-9+.-]*:/i.test(href)) return `<a href="${escapeHtml(href)}">${inner}</a>`;
    const [path, anchor] = href.split("#");
    const file = (path ?? "").replace(/^\.\//, "");
    if (path === "") return `<a href="#${ch.id}--${anchor}">${inner}</a>`;
    const target = chapterByFile.get(file);
    if (target !== undefined) {
      return `<a href="#${anchor === undefined ? `${target.id}--top` : `${target.id}--${anchor}`}">${inner}</a>`;
    }
    // Fuera de la guía (docs/, spec/): en el PDF no hay a dónde enlazar; se deja el texto.
    return `<span class="ext">${inner}</span>`;
  };
  const html = marked.parse(readFileSync(resolve(guideDir, ch.file), "utf8"), {
    renderer,
    gfm: true,
  });
  return `<section class="chapter" id="${ch.id}--top">\n${html}</section>`;
}

const body = chapters.map(renderChapter).join("\n");
const tocHtml = toc
  .map((e) => `<li class="d${e.depth}"><a href="#${e.id}">${escapeHtml(e.text)}</a></li>`)
  .join("\n");

const cover = `<section class="cover">
  <p class="kicker">guardian</p>
  <h1>Guía de implementación</h1>
  <p class="sub">Servidor de autorización OAuth 2.1 / OIDC y librerías Node y Java para proteger APIs, SPAs y servicios.</p>
  ${guideVersion ? `<p class="meta">Versión ${guideVersion}</p>` : ""}
</section>`;

const css = `
@page { size: A4; margin: 18mm 15mm 20mm 15mm; }
* { box-sizing: border-box; }
html { font-family: "Segoe UI", "Helvetica Neue", Arial, sans-serif; font-size: 10pt; color: #1a1d23; }
body { margin: 0; line-height: 1.45; }
.cover { height: 235mm; display: flex; flex-direction: column; justify-content: center; page-break-after: always; border-left: 6px solid #2f5bea; padding-left: 14mm; }
.cover .kicker { text-transform: uppercase; letter-spacing: .2em; color: #2f5bea; font-weight: 600; margin: 0; }
.cover h1 { font-size: 34pt; margin: 6mm 0; border: 0; }
.cover .sub { font-size: 13pt; color: #4a5160; max-width: 140mm; }
.cover .meta { color: #6b7280; margin-top: 14mm; }
.toc { page-break-after: always; }
.toc h1 { font-size: 20pt; }
.toc ol { list-style: none; padding: 0; margin: 0; }
.toc li { margin: 1.2mm 0; }
.toc li.d1 { font-weight: 600; margin-top: 3.5mm; }
.toc li.d2 { padding-left: 7mm; font-size: 9pt; color: #374151; }
.toc a { color: inherit; text-decoration: none; }
.chapter { page-break-before: always; }
h1 { font-size: 21pt; border-bottom: 2px solid #2f5bea; padding-bottom: 2mm; margin-top: 0; }
h2 { font-size: 14pt; margin-top: 8mm; border-bottom: 1px solid #d5d9e0; padding-bottom: 1mm; }
h3 { font-size: 11.5pt; margin-top: 6mm; }
h1, h2, h3, h4 { page-break-after: avoid; break-after: avoid; }
p, li { orphans: 3; widows: 3; }
a { color: #2f5bea; text-decoration: none; }
.ext { color: #374151; }
code { font-family: Consolas, "Courier New", monospace; font-size: 8.6pt; background: #f1f3f7; padding: 0 1mm; border-radius: 1mm; }
pre { background: #f6f8fb; border: 1px solid #dde2ea; border-radius: 1.5mm; padding: 2.5mm 3mm; white-space: pre-wrap; word-break: break-word; overflow-wrap: anywhere; font-size: 8.3pt; page-break-inside: auto; }
pre code { background: none; padding: 0; font-size: inherit; }
pre.mermaid { background: #fff; border: 1px solid #e4e7ee; text-align: center; white-space: normal; page-break-inside: avoid; break-inside: avoid; }
pre.mermaid svg { max-width: 100%; height: auto; }
table { border-collapse: collapse; width: 100%; margin: 3mm 0; font-size: 8.4pt; page-break-inside: auto; table-layout: auto; }
th, td { border: 1px solid #d5d9e0; padding: 1.2mm 2mm; vertical-align: top; overflow-wrap: anywhere; word-break: break-word; }
th { background: #eef1f7; text-align: left; }
tr { page-break-inside: avoid; }
blockquote { margin: 3mm 0; padding: 1mm 4mm; border-left: 3px solid #2f5bea; background: #f4f7ff; color: #374151; }
img { max-width: 100%; }
hr { border: 0; border-top: 1px solid #d5d9e0; }
`;

const html = `<!doctype html><html lang="es"><head><meta charset="utf-8"><title>guardian - Guía de implementación</title><style>${css}</style></head>
<body>
${cover}
<section class="toc"><h1>Índice</h1><ol>${tocHtml}</ol></section>
${body}
</body></html>`;

// ---- render --------------------------------------------------------------------------------------
if (!existsSync(mermaidJs)) fail(new Error(`no está ${mermaidJs}; correr pnpm install en node/`));
let browser;
try {
  browser = await chromium.launch();
} catch (err) {
  console.error(
    "build-guide-pdf: no se pudo abrir Chromium. Instalarlo con: cd node/e2e && pnpm exec playwright install chromium\n" +
      String(err?.message ?? err),
  );
  process.exit(1);
}
try {
  const page = await browser.newPage();
  await page.setContent(html, { waitUntil: "load" });
  await page.addScriptTag({ path: mermaidJs });
  const failures = await page.evaluate(async () => {
    const mm = globalThis.mermaid;
    mm.initialize({
      startOnLoad: false,
      securityLevel: "strict",
      theme: "neutral",
      flowchart: { useMaxWidth: true },
      sequence: { useMaxWidth: true },
    });
    const errors = [];
    const nodes = Array.from(document.querySelectorAll("pre.mermaid"));
    let i = 0;
    for (const node of nodes) {
      i += 1;
      const source = node.textContent ?? "";
      try {
        const { svg } = await mm.render(`mmd-${i}`, source);
        node.innerHTML = svg;
      } catch (e) {
        const chapter = node.closest("section.chapter")?.id ?? "?";
        errors.push(
          `${chapter} diagrama #${i}: ${String(e?.message ?? e).split("\n")[0]} :: ${source.split("\n")[0]}`,
        );
      }
    }
    return { errors, total: nodes.length };
  });
  if (failures.errors.length > 0) {
    for (const e of failures.errors) console.error(`mermaid: ${e}`);
    console.error(
      `build-guide-pdf: ${failures.errors.length} de ${failures.total} diagramas no se renderizan`,
    );
    process.exitCode = 1;
  } else {
    mkdirSync(dirname(outPath), { recursive: true });
    await page.pdf({
      path: outPath,
      format: "A4",
      printBackground: true,
      displayHeaderFooter: true,
      headerTemplate: "<span></span>",
      footerTemplate:
        '<div style="width:100%;font-size:8px;color:#6b7280;padding:0 15mm;display:flex;justify-content:space-between;font-family:Arial,sans-serif"><span>guardian · Guía de implementación</span><span><span class="pageNumber"></span> / <span class="totalPages"></span></span></div>',
      margin: { top: "18mm", bottom: "20mm", left: "15mm", right: "15mm" },
    });
    const size = statSync(outPath).size;
    if (size < 10_000) throw new Error(`PDF sospechosamente chico (${size} bytes)`);
    console.log(
      `build-guide-pdf: ${chapters.length} capítulos, ${failures.total} diagramas, ${outPath} (${Math.round(size / 1024)} KiB)`,
    );
  }
} finally {
  await browser.close();
}
