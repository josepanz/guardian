// Prepara la carpeta de salida: borra las capturas y los hallazgos de la corrida anterior.
import { execFileSync } from "node:child_process";
import { mkdirSync, readdirSync, rmSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { FINDINGS_FILE, OUT_DIR } from "./helpers";

export default function globalSetup(): void {
  process.env.WALK_RUN_ID ??= String(Date.now());
  mkdirSync(OUT_DIR, { recursive: true });
  // WALK_KEEP=1: conserva capturas y hallazgos de la corrida anterior (para encadenar corridas).
  if (process.env.WALK_KEEP !== "1") {
    for (const f of readdirSync(OUT_DIR)) if (f.endsWith(".png")) rmSync(join(OUT_DIR, f));
    rmSync(FINDINGS_FILE, { force: true });
  }
  // El autoregistro del tenant demo no se habilita desde la consola: se deja listo para el recorrido.
  execFileSync(process.execPath, [fileURLToPath(new URL("./demo-prepare.mjs", import.meta.url))], {
    stdio: "inherit",
  });
}
