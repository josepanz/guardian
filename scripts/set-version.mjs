#!/usr/bin/env node
// Propaga la versión lockstep a todos los manifiestos: package.json de node/ y gradle.properties de java/.
// Uso: node scripts/set-version.mjs <x.y.z[-pre.N]>
import { readFileSync, writeFileSync, readdirSync, existsSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const version = process.argv[2];
if (!version || !/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(version)) {
  console.error("Uso: node scripts/set-version.mjs <x.y.z[-pre.N]>");
  process.exit(1);
}

// `SET_VERSION_ROOT` permite probar el script sobre una copia del arbol (scripts/set-version.test.mjs).
const root = process.env.SET_VERSION_ROOT ?? join(dirname(fileURLToPath(import.meta.url)), "..");

function setPackageVersion(file) {
  const pkg = JSON.parse(readFileSync(file, "utf8"));
  pkg.version = version;
  writeFileSync(file, `${JSON.stringify(pkg, null, 2)}\n`);
}

for (const group of ["packages", "apps"]) {
  const dir = join(root, "node", group);
  if (!existsSync(dir)) continue;
  for (const name of readdirSync(dir)) {
    const file = join(dir, name, "package.json");
    if (existsSync(file)) setPackageVersion(file);
  }
}

const gradleProps = join(root, "java", "gradle.properties");
const props = readFileSync(gradleProps, "utf8").replace(/^version=.*$/m, `version=${version}`);
writeFileSync(gradleProps, props);

// Tag de las imagenes `ghcr.io/josepanz/guardian-*` en los despliegues de ejemplo: SOLO en versiones
// estables (sin sufijo -pre) y SOLO si el tag vigente es x.y.z (los `beta`, `next` y `0.0.0-set-by-deploy`
// de los overlays no se tocan). Archivos: render.yaml, fly.toml.example, deploy/docker/compose.standalone.yaml, los kustomization de deploy/k8s y
// `version`/`appVersion` de deploy/helm/guardian/Chart.yaml (el tag de imagen del chart es su appVersion).
// El promotion-gate (.github/workflows/promotion-gate.yml) acepta estos cambios como "de release" solo
// si cambia unicamente la linea del tag: si se agregan patrones aca, se agregan alli.
function* kustomizations(dir) {
  if (!existsSync(dir)) return;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) yield* kustomizations(full);
    else if (entry.name === "kustomization.yaml") yield full;
  }
}

function setImageTags(file, pattern) {
  if (!existsSync(file)) return 0;
  const before = readFileSync(file, "utf8");
  const after = before.replace(pattern, `$1${version}$3`);
  if (after !== before) writeFileSync(file, after);
  return after === before ? 0 : 1;
}

if (!version.includes("-")) {
  const inline = /(ghcr\.io\/josepanz\/guardian-[a-z-]+:)(\d+\.\d+\.\d+)(["\s]|$)/gm;
  const kustomize = /^(\s+newTag: )(\d+\.\d+\.\d+)(\s+# guardian-[a-z-]+)$/gm;
  let changed = 0;
  for (const f of ["render.yaml", "fly.toml.example"]) {
    changed += setImageTags(join(root, "deploy", "paas", f), inline);
  }
  changed += setImageTags(join(root, "deploy", "docker", "compose.standalone.yaml"), inline);
  for (const f of kustomizations(join(root, "deploy", "k8s"))) {
    changed += setImageTags(f, kustomize);
  }
  // Chart de Helm: version y appVersion en lockstep (solo si hoy son x.y.z).
  const chart = join(root, "deploy", "helm", "guardian", "Chart.yaml");
  changed += setImageTags(chart, /^(version: )(\d+\.\d+\.\d+)()$/m);
  changed += setImageTags(chart, /^(appVersion: ")(\d+\.\d+\.\d+)(")$/m);
  console.log(`Tags de imagen actualizados en ${changed} archivo(s) de deploy/.`);
}
console.log(`Versión ${version} aplicada.`);
