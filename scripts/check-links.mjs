#!/usr/bin/env node
// Verifica los enlaces relativos de todos los .md versionados: que el archivo o directorio exista y
// que la ancla (#heading, slug estilo GitHub) exista en el destino. Sin dependencias. Sale con 1 si hay rotos.
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, statSync } from "node:fs";
import { dirname, resolve } from "node:path";

const root = execFileSync("git", ["rev-parse", "--show-toplevel"], { encoding: "utf8" }).trim();
const files = execFileSync("git", ["ls-files", "*.md"], { cwd: root, encoding: "utf8" })
  .split("\n")
  .filter((f) => f !== "" && existsSync(resolve(root, f)));

/** Quita bloques de código (``` y ~~~) para no interpretar su contenido. */
function stripFences(text) {
  const out = [];
  let fence = null;
  for (const line of text.split("\n")) {
    const m = /^\s*(`{3,}|~{3,})/.exec(line);
    if (m !== null) {
      if (fence === null) fence = m[1][0];
      else if (m[1][0] === fence) fence = null;
      out.push("");
      continue;
    }
    out.push(fence === null ? line : "");
  }
  return out.join("\n");
}

function slugify(heading) {
  const plain = heading
    .replace(/!?\[([^\]]*)\]\([^)]*\)/g, "$1")
    .replace(/[`*_~]/g, (c) => (c === "_" ? "_" : ""))
    .trim()
    .toLowerCase();
  return plain.replace(/[^\p{L}\p{N}\p{M}_\- ]/gu, "").replace(/ /g, "-");
}

const anchorCache = new Map();
function anchorsOf(path) {
  if (anchorCache.has(path)) return anchorCache.get(path);
  const seen = new Map();
  const set = new Set();
  const text = stripFences(readFileSync(path, "utf8"));
  for (const line of text.split("\n")) {
    const m = /^ {0,3}#{1,6}\s+(.*?)\s*#*\s*$/.exec(line);
    if (m === null) continue;
    const base = slugify(m[1]);
    const n = seen.get(base) ?? 0;
    seen.set(base, n + 1);
    set.add(n === 0 ? base : `${base}-${n}`);
  }
  for (const m of text.matchAll(/<a\s+(?:name|id)="([^"]+)"/g)) set.add(m[1]);
  anchorCache.set(path, set);
  return set;
}

// Capítulo aportado por otra rama (librerías Java): mientras no exista en esta rama, los enlaces
// a él no se cuentan como rotos. Cuando el archivo está, se verifica todo (ancla incluida).
const EXTERNAL_PENDING = new Set(["docs/guide/08-librerias-java.md"]);

let checked = 0;
const broken = [];
for (const file of files) {
  const abs = resolve(root, file);
  const text = stripFences(readFileSync(abs, "utf8")).replace(/`[^`\n]*`/g, "");
  const targets = [];
  for (const m of text.matchAll(/!?\[[^\]]*\]\(\s*<?([^)\s>]+)>?(?:\s+"[^"]*")?\s*\)/g))
    targets.push(m[1]);
  for (const m of text.matchAll(/^\s{0,3}\[[^\]]+\]:\s+(\S+)/gm)) targets.push(m[1]);
  for (const raw of targets) {
    if (/^([a-z][a-z0-9+.-]*:|\/\/)/i.test(raw)) continue;
    const hash = raw.indexOf("#");
    const pathPart = decodeURIComponent(hash === -1 ? raw : raw.slice(0, hash));
    const anchor = hash === -1 ? "" : decodeURIComponent(raw.slice(hash + 1));
    const dest = pathPart === "" ? abs : resolve(dirname(abs), pathPart);
    checked += 1;
    if (!existsSync(dest)) {
      if (EXTERNAL_PENDING.has(dest.slice(root.length + 1).replaceAll("\\", "/"))) continue;
      broken.push(`${file}: no existe ${raw}`);
      continue;
    }
    if (anchor === "") continue;
    if (!statSync(dest).isFile() || !dest.endsWith(".md")) continue;
    if (!anchorsOf(dest).has(anchor.toLowerCase()))
      broken.push(`${file}: ancla inexistente ${raw}`);
  }
}

for (const b of broken) console.error(b);
console.log(
  `check-links: ${files.length} archivos, ${checked} enlaces verificados, ${broken.length} rotos`,
);
process.exit(broken.length === 0 ? 0 : 1);
