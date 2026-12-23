// Cierre del recorrido: falla si algún chequeo (consola, HTTP inesperado, claves i18n crudas) dejó
// hallazgos en `hallazgos.jsonl`, y los lista.
import { existsSync, readFileSync } from "node:fs";
import { expect, test } from "./support/fixtures";
import { FINDINGS_FILE } from "./support/helpers";

test("sin hallazgos de consola, HTTP ni i18n en todo el recorrido", () => {
  const lines = existsSync(FINDINGS_FILE)
    ? readFileSync(FINDINGS_FILE, "utf8")
        .split("\n")
        .filter((l) => l !== "")
    : [];
  const found = lines.map((l) => {
    const f = JSON.parse(l) as { screen: string; detail: string };
    return `${f.screen}: ${f.detail}`;
  });
  expect(found, `hallazgos: ${String(found.length)}`).toEqual([]);
});
