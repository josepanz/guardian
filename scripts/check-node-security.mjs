#!/usr/bin/env node
// Compara el minimo de `engines.node` con el ultimo release de SEGURIDAD de cada linea (22 y 24)
// publicado en nodejs.org. Nunca falla el pipeline: emite un aviso y las salidas `outdated` y
// `summary` para que el workflow abra un issue. Sin dependencias: usa fetch global de Node 22+.
import { appendFileSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const engines = JSON.parse(readFileSync(join(root, "node", "package.json"), "utf8")).engines.node;

/** Minimos por linea, leidos de `^22.24.0 || >=24.24.0`. */
const minimums = new Map();
for (const m of engines.matchAll(/(\d+)\.(\d+)\.(\d+)/g)) {
  minimums.set(Number(m[1]), [Number(m[1]), Number(m[2]), Number(m[3])]);
}

const parse = (v) => v.replace(/^v/, "").split(".").map(Number);
const newer = (a, b) => {
  for (let i = 0; i < 3; i++) if (a[i] !== b[i]) return a[i] > b[i];
  return false;
};

let lines = [];
try {
  const res = await fetch("https://nodejs.org/dist/index.json", {
    signal: AbortSignal.timeout(20_000),
  });
  if (!res.ok) throw new Error(`HTTP ${String(res.status)}`);
  const releases = await res.json();
  for (const [major, min] of minimums) {
    const security = releases
      .filter((r) => r.security === true && parse(r.version)[0] === major)
      .map((r) => parse(r.version))
      .sort((a, b) => (newer(a, b) ? -1 : 1))[0];
    if (security !== undefined && newer(security, min)) {
      lines.push(
        `Node ${String(major)}: release de seguridad ${security.join(".")} mas nuevo que el minimo ${min.join(".")} de engines.`,
      );
    }
  }
} catch (e) {
  console.log(
    `::warning::No se pudo consultar nodejs.org (${e instanceof Error ? e.message : "error"})`,
  );
  lines = [];
}

const outdated = lines.length > 0;
for (const l of lines) console.log(`::warning::${l}`);
if (!outdated) console.log("Los minimos de engines estan al dia con los releases de seguridad.");
const out = process.env.GITHUB_OUTPUT;
if (out !== undefined) {
  appendFileSync(out, `outdated=${String(outdated)}\n`);
  appendFileSync(
    out,
    `summary=${lines.join(" ")} Subir engines, .nvmrc, la matriz de CI y los Dockerfile.\n`,
  );
}
