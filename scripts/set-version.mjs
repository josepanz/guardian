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

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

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
console.log(`Versión ${version} aplicada.`);
