// Utilidades del recorrido: capturas numeradas, recolector de errores (consola, HTTP >= 400, claves
// i18n crudas), contraseñas de la demo y generación de tokens de un solo uso para la demo local.
import { execFileSync } from "node:child_process";
import { appendFileSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import type { Page } from "@playwright/test";

export const DEMO_DIR = process.env.WALK_DEMO_DIR ?? join(homedir(), "Documents", "guardian-demo");
// Artefactos fuera del disco C (poco espacio): D:\guardian-qa\recorrido\capturas por defecto.
export const OUT_DIR = process.env.WALK_OUT_DIR ?? "D:\\guardian-qa\\recorrido\\capturas";
export const FINDINGS_FILE = join(OUT_DIR, "hallazgos.jsonl");
/** Identificador de la corrida (lo fija global-setup): nombres únicos de datos de prueba. */
export const RUN_ID = process.env.WALK_RUN_ID ?? String(Date.now());
export const BASE = process.env.WALK_BASE_URL ?? "http://localhost:3000";

const secret = (name: string): string => readFileSync(join(DEMO_DIR, name), "utf8").trim();
export interface AdminIdentity {
  readonly email: string;
  readonly password: () => string;
  /** Archivo del secreto TOTP (se enrola la primera vez); fuera del repo. */
  readonly totpFile: string;
}
export const QA_ADMIN: AdminIdentity = {
  email: "qa.admin@example.com",
  password: () => secret(".qa-admin-password"),
  totpFile: join(OUT_DIR, "..", ".qa-admin-totp.json"),
};
/** Segundo admin de QA (aprobaciones maker-checker); lo crea `support/qa-admin2.mjs`. */
export const QA_ADMIN2: AdminIdentity = {
  email: "qa.admin2@example.com",
  password: () => readFileSync(join(OUT_DIR, "..", ".qa-admin2-password"), "utf8").trim(),
  totpFile: join(OUT_DIR, "..", ".qa-admin2-totp.json"),
};
export const DEMO_PASSWORD = (): string => secret(".demo-users-password");

/** Siguiente número libre: sigue las capturas ya escritas (sobrevive a reinicios del worker). */
function nextNumber(): number {
  const nums = readdirSync(OUT_DIR).flatMap((f) => {
    const m = /^(\d+)-.*\.png$/.exec(f);
    return m?.[1] === undefined ? [] : [Number(m[1])];
  });
  return Math.max(0, ...nums) + 1;
}

/** Captura de página completa `NN-nombre.png` (la numeración sigue el orden de ejecución). */
export async function shot(page: Page, name: string): Promise<void> {
  mkdirSync(OUT_DIR, { recursive: true });
  await page.screenshot({
    path: join(OUT_DIR, `${String(nextNumber()).padStart(2, "0")}-${name}.png`),
    fullPage: true,
  });
}

/** Registra un hallazgo (una línea JSON) para el resumen final. */
export function finding(screen: string, kind: string, detail: string): void {
  mkdirSync(OUT_DIR, { recursive: true });
  appendFileSync(FINDINGS_FILE, `${JSON.stringify({ screen, kind, detail })}\n`);
}

// Clave i18n cruda: `grupo.subgrupo` en minúsculas/camelCase, sin espacios; excluye dominios y archivos.
const RAW_KEY = /^[a-z][a-zA-Z0-9]*(\.[a-zA-Z0-9]+)+$/;
const NOT_KEY = /\.(com|org|net|py|json|csv|png|svg|js|css|html|txt|md)$/i;

/** Textos visibles que parecen una clave i18n sin traducir. */
export async function rawKeys(page: Page): Promise<string[]> {
  return page.evaluate(
    ([source, flags, exclude]) => {
      const raw = new RegExp(source as string, flags as string);
      const skip = new RegExp(exclude as string, "i");
      const found = new Set<string>();
      const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
      for (let n = walker.nextNode(); n !== null; n = walker.nextNode()) {
        const text = (n.textContent ?? "").trim();
        // Datos (celdas de tabla, código) pueden ser identificadores legítimos como `token.issue`.
        if (n.parentElement?.closest("td, code, pre, li.gd-chip") != null) continue;
        if (raw.test(text) && !skip.test(text)) found.add(text);
      }
      for (const el of document.querySelectorAll("[aria-label],[placeholder],[title]")) {
        for (const a of ["aria-label", "placeholder", "title"]) {
          const v = (el.getAttribute(a) ?? "").trim();
          if (raw.test(v) && !skip.test(v)) found.add(v);
        }
      }
      return [...found];
    },
    [RAW_KEY.source, RAW_KEY.flags, NOT_KEY.source],
  );
}

export interface Probe {
  /** Verifica lo acumulado desde la última llamada: consola, HTTP >= 400, claves crudas. */
  check: (
    screen: string,
    opts?: { allowHttp?: RegExp[]; allowConsole?: RegExp[]; allowKeys?: RegExp[] },
  ) => Promise<void>;
}

/** Engancha un recolector a la página. `allowHttp` se compara contra `"<status> <método> <url>"`. */
export function probe(page: Page): Probe {
  const problems: string[] = [];
  page.on("console", (m) => {
    if (m.type() === "error") problems.push(`console: ${m.text()}`);
  });
  page.on("pageerror", (e) => problems.push(`pageerror: ${e.message}`));
  page.on("response", (r) => {
    if (r.status() >= 400)
      problems.push(`http: ${String(r.status())} ${r.request().method()} ${r.url()}`);
  });
  page.on("requestfailed", (r) => {
    // ERR_ABORTED: la propia página cancela un fetch al navegar (redirección); no es un fallo.
    if (r.failure()?.errorText === "net::ERR_ABORTED") return;
    problems.push(`requestfailed: ${r.method()} ${r.url()} ${r.failure()?.errorText ?? ""}`);
  });
  return {
    async check(screen, opts = {}) {
      const keys = await rawKeys(page).catch(async () => {
        await page.waitForLoadState("load"); // navegación en curso: un reintento
        return rawKeys(page);
      });
      const taken = problems.splice(0).filter((p) => {
        if (p.startsWith("http: ")) {
          const line = p.slice(6);
          return !(opts.allowHttp ?? []).some((re) => re.test(line));
        }
        // El detalle de un fallo de red ya queda en la línea `http:`; se descarta el eco de la consola.
        if (p.startsWith("console: Failed to load resource")) return false;
        return !(opts.allowConsole ?? []).some((re) => re.test(p));
      });
      const shownKeys = keys.filter((k) => !(opts.allowKeys ?? []).some((re) => re.test(k)));
      const all = [...taken, ...shownKeys.map((k) => `i18n-crudo: ${k}`)];
      for (const p of all) finding(screen, p.split(":")[0] ?? "?", p);
      // No corta el recorrido: los hallazgos se juntan y los reporta `999-resumen.walk.ts`.
      if (all.length > 0) console.log(`HALLAZGO «${screen}»:\n  ${all.join("\n  ")}`);
    },
  };
}

/** Token de un solo uso para un usuario de la demo (ver support/issue-token.mjs). */
export function issueToken(
  email: string,
  purpose: "email_verification" | "password_reset",
): string {
  const script = fileURLToPath(new URL("./issue-token.mjs", import.meta.url));
  return execFileSync(process.execPath, [script, email, purpose], { encoding: "utf8" }).trim();
}

/** Lee el valor de un `data-*`/texto de la página con `page.locator(...).innerText()` sin esperar de más. */
export async function settle(page: Page, ms = 400): Promise<void> {
  await page.waitForLoadState("networkidle").catch(() => undefined);
  await page.waitForTimeout(ms);
}

const PACE_FILE = join(OUT_DIR, ".pace.json");
const PACE_LIMIT = 6; // el servidor limita a 10 por minuto por ruta e IP en los formularios y el BFF
const PACE_WINDOW_MS = 60_000;

/**
 * Espera lo necesario para no pasar el límite por minuto de las rutas de formulario del servidor
 * (429). Los tiempos se guardan en un archivo para sobrevivir a reinicios del worker.
 */
export async function pace(key: string): Promise<void> {
  for (;;) {
    mkdirSync(OUT_DIR, { recursive: true });
    let all: Record<string, number[]> = {};
    try {
      all = JSON.parse(readFileSync(PACE_FILE, "utf8")) as Record<string, number[]>;
    } catch {
      all = {};
    }
    const now = Date.now();
    const recent = (all[key] ?? []).filter((t) => now - t < PACE_WINDOW_MS);
    if (recent.length < PACE_LIMIT) {
      all[key] = [...recent, now];
      writeFileSync(PACE_FILE, JSON.stringify(all));
      return;
    }
    const wait = PACE_WINDOW_MS - (now - (recent[0] ?? now)) + 250;
    await new Promise((r) => setTimeout(r, wait));
  }
}

// --- TOTP persistente de qa.admin (se enrola una vez; el secreto queda en un archivo local fuera del repo)

export interface TotpState {
  secret: string;
  lastStep: number;
}

export function readTotpState(who: AdminIdentity = QA_ADMIN): TotpState | undefined {
  try {
    return JSON.parse(readFileSync(who.totpFile, "utf8")) as TotpState;
  } catch {
    return undefined;
  }
}

export function writeTotpState(state: TotpState, who: AdminIdentity = QA_ADMIN): void {
  mkdirSync(join(OUT_DIR, ".."), { recursive: true });
  writeFileSync(who.totpFile, JSON.stringify(state));
}

/** Id público de un tenant de la demo por su slug (ver support/tenant-id.mjs). */
export function tenantPublicId(slug: string): string {
  const script = fileURLToPath(new URL("./tenant-id.mjs", import.meta.url));
  return execFileSync(process.execPath, [script, slug], { encoding: "utf8" }).trim();
}
