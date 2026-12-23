// Errores de login (clave mala, usuario bloqueado, deshabilitado). VA AL FINAL a propósito: cada
// intento fallido suma al bloqueo por IP del servidor (20 por ventana, luego 429 escalonado) y
// frenaría los recorridos siguientes. Son pocos intentos por corrida; no repetir en ráfaga.
import { type Page } from "@playwright/test";
import { expect, test } from "./support/fixtures";
import { DEMO_PASSWORD, pace, probe, shot } from "./support/helpers";

const WRONG = "una-clave-incorrecta-123";

async function openLogin(page: Page): Promise<void> {
  await pace("bff-login");
  await page.goto("/");
  await page.waitForURL(/\/login\?interaction_id=/);
  await expect(page.getByRole("heading", { name: "Iniciar sesión" })).toBeVisible();
}

async function fillLogin(page: Page, email: string, password: string): Promise<void> {
  await pace("login");
  await page.getByLabel("Correo electrónico").fill(email);
  await page.getByLabel("Contraseña").fill(password);
  await page.getByRole("button", { name: "Ingresar", exact: true }).click();
}

test("errores de login: clave mala, usuario bloqueado y deshabilitado", async ({ page }) => {
  const p = probe(page);
  const denied = { allowHttp: [/^4\d\d POST .*\/v1\/(interactions|login)/, /^40[13] /] };
  await openLogin(page);
  await fillLogin(page, "ana.gomez@example.com", WRONG);
  await expect(page.getByText("Correo o contraseña incorrectos.")).toBeVisible();
  await shot(page, "login-clave-incorrecta");
  for (const [who, name] of [
    ["fabian.lima", "bloqueado"],
    ["elena.paz", "deshabilitado"],
  ] as const) {
    await fillLogin(page, `${who}@example.com`, DEMO_PASSWORD());
    // Mensaje único a propósito (anti-enumeración): no revela el estado de la cuenta.
    await expect(page.getByText("Correo o contraseña incorrectos.")).toBeVisible();
    await shot(page, `login-usuario-${name}`);
  }
  await p.check("errores de login", denied);
});
