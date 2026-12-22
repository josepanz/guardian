// Sesión de qa.admin en admin-console para los recorridos: login (términos, MFA, enrolado inicial del
// TOTP) y step-up cuando la consola pide MFA reciente.
import { readFileSync } from "node:fs";
import { expect, type Browser, type BrowserContext, type Page } from "@playwright/test";
import { totp } from "../../tests/helpers";
import { applyLocalBuild } from "./local-build";
import { QA_ADMIN, pace, probe, readTotpState, writeTotpState, type Probe } from "./helpers";

// Los tutoriales arrancan solos la primera vez: se marcan como vistos (ids de `tours.ts`).
export const TOUR_IDS = [
  ...readFileSync(
    new URL("../../../apps/admin-console/src/tour/tours.ts", import.meta.url),
    "utf8",
  ).matchAll(/^ {2}"?([a-zA-Z-]+)"?: \[/gm),
].flatMap((m) => (m[1] === undefined ? [] : [m[1]]));

/** Código TOTP de qa.admin posterior al último paso usado (espera al reloj si hace falta). */
export async function adminCode(): Promise<string> {
  const st = readTotpState();
  if (st === undefined) throw new Error("qa.admin no tiene TOTP guardado");
  while (Math.floor(Date.now() / 30_000) <= st.lastStep)
    await new Promise((r) => setTimeout(r, 1000));
  const step = Math.floor(Date.now() / 30_000);
  writeTotpState({ ...st, lastStep: step });
  return totp(st.secret);
}

/** Si la consola pide MFA reciente (step-up), lo cumple y devuelve `true` para repetir la acción. */
export async function stepUpIfAsked(page: Page): Promise<boolean> {
  const again = page.getByRole("button", { name: "Verificar de nuevo" });
  if (!(await again.isVisible().catch(() => false))) return false;
  await again.click();
  const field = page.getByRole("textbox", { name: "Código", exact: true });
  await expect(field).toBeVisible();
  await field.fill(await adminCode());
  await pace("mfa");
  await page.getByRole("button", { name: "Verificar" }).click();
  await expect(page.getByRole("link", { name: "Tenants" })).toBeVisible();
  return true;
}

export interface AdminSession {
  readonly context: BrowserContext;
  readonly page: Page;
  readonly p: Probe;
}

export async function loginAdmin(
  browser: Browser,
  viewport = { width: 1366, height: 900 },
): Promise<AdminSession> {
  const context = await browser.newContext({ locale: "es-AR", viewport });
  await applyLocalBuild(context);
  await context.addInitScript((ids: string[]) => {
    window.localStorage.setItem(
      "gd-admin-tours:v1",
      JSON.stringify(Object.fromEntries(ids.map((id) => [id, true]))),
    );
  }, TOUR_IDS);
  const page = await context.newPage();
  const p = probe(page);
  await pace("bff-login");
  await page.goto("/");
  await page.waitForURL(/\/login\?interaction_id=/);
  await pace("login");
  await page.getByLabel("Correo electrónico").fill(QA_ADMIN.email);
  await page.getByLabel("Contraseña").fill(QA_ADMIN.password());
  await page.getByRole("button", { name: "Ingresar", exact: true }).click();
  const terms = page.getByLabel(/Acepto/);
  const home = page.getByRole("heading", { level: 1, name: "Inicio" });
  const mfa = page.getByRole("heading", { name: "Verificación en dos pasos" });
  await expect(terms.or(home).or(mfa)).toBeVisible();
  if (await terms.isVisible()) {
    await terms.check();
    await page.getByRole("button", { name: "Aceptar y continuar" }).click();
  }
  await expect(home.or(mfa)).toBeVisible();
  if (await mfa.isVisible()) {
    await page.getByRole("textbox", { name: "Código", exact: true }).fill(await adminCode());
    await pace("mfa");
    await page.getByRole("button", { name: "Verificar" }).click();
  }
  await expect(home).toBeVisible();
  if (readTotpState() === undefined) {
    // Primer uso: se enrola TOTP en Mi cuenta (la consola lo exige para acciones sensibles).
    await page.goto("/account");
    await page.getByRole("button", { name: "App autenticadora" }).click();
    const secret = (await page.locator("code").first().textContent()) ?? "";
    expect(secret).toMatch(/^[A-Z2-7]{16,}$/);
    writeTotpState({ secret, lastStep: Math.floor(Date.now() / 30_000) });
    await page.getByRole("textbox", { name: "Código", exact: true }).fill(totp(secret));
    await page.getByRole("button", { name: "Confirmar" }).click();
    await expect(page.getByRole("list", { name: "Códigos de recuperación" })).toBeVisible();
    await page.getByRole("button", { name: "Ya los guardé, continuar" }).click();
    await page.goto("/");
    await expect(home).toBeVisible();
  }
  await p.check("admin: login", { allowHttp: [/^401 GET .*\/v1\/(me|session\/csrf)/] });
  return { context, page, p };
}
