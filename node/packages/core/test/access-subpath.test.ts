// El subpath `/access` es apto para navegador: su grafo de imports local no toca `node:crypto` ni
// ninguna API de Node, y expone la misma coincidencia de permisos y acr que el resto del core.
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import * as browser from "../src/access/browser.js";
import {
  permissionMatches as corePermissionMatches,
  satisfiesAcr as coreSatisfiesAcr,
} from "../src/index.js";

const SRC = resolve(dirname(fileURLToPath(import.meta.url)), "../src/access");

function graph(entry: string, seen = new Set<string>()): Set<string> {
  if (seen.has(entry)) return seen;
  seen.add(entry);
  const text = readFileSync(resolve(SRC, entry), "utf8");
  for (const m of text.matchAll(/from\s+"(\.[^"]+)"/g)) {
    graph((m[1] ?? "").replace(/^\.\//, "").replace(/\.js$/, ".ts"), seen);
  }
  return seen;
}

describe("subpath /access", () => {
  it("su grafo de imports no usa node:crypto, crypto ni módulos de Node", () => {
    const files = graph("browser.ts");
    expect([...files].sort()).toEqual(["acr.ts", "browser.ts", "permissions.ts"]);
    for (const f of files) {
      expect(readFileSync(resolve(SRC, f), "utf8")).not.toMatch(
        /from\s+"(node:|crypto|fs|net|buffer)/,
      );
    }
  });

  it("es la MISMA lógica que expone el core", () => {
    expect(browser.permissionMatches).toBe(corePermissionMatches);
    expect(browser.satisfiesAcr).toBe(coreSatisfiesAcr);
  });

  it("coincidencia de permisos con comodín y acr con niveles", () => {
    expect(browser.permissionMatches("users:*", "users:read")).toBe(true);
    expect(browser.permissionMatches("users:*", "roles:read")).toBe(false);
    expect(browser.permissionMatches("*", "users:read")).toBe(false);
    expect(browser.allPermissionsGranted(["a:*", "b:read"], ["a:x", "b:read"])).toBe(true);
    expect(browser.anyPermissionGranted(["a:x"], ["b:x", "a:x"])).toBe(true);
    expect(browser.satisfiesAcr(browser.ACR_MFA, browser.ACR_SINGLE)).toBe(true);
    expect(browser.satisfiesAcr(browser.ACR_SINGLE, browser.ACR_MFA)).toBe(false);
    expect(browser.satisfiesAcr("desconocido", browser.ACR_SINGLE)).toBe(false);
  });
});
