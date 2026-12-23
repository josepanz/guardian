// Mi cuenta (/account) con un usuario común (el creado en el recorrido de login-ui): perfil,
// documentos aceptados, sesiones, MFA (enrolar, códigos de recuperación), step-up, cambio de
// contraseña, logout y el segundo factor en el siguiente login.
import { type Page } from "@playwright/test";
import { expect, test } from "./support/fixtures";
import { totp } from "../tests/helpers";
import { BASE, RUN_ID, issueToken, pace, probe, settle, shot } from "./support/helpers";

const EMAIL = `walk.${RUN_ID}@example.com`;
const PASSWORD = "Walkthrough-cuenta-2026-aaa";
const NEXT_PASSWORD = "Walkthrough-cuenta-2026-bbb";
const PUBLIC_401 = /^401 GET .*\/v1\/(me|session\/csrf)/;

let secret = "";
/** Último paso TOTP (30 s) consumido: el servidor no acepta reusar un paso. */
let lastStep = 0;

/** Código válido de un paso posterior al último usado (espera al reloj si hace falta). */
async function freshCode(): Promise<string> {
  while (Math.floor(Date.now() / 30_000) <= lastStep) await new Promise((r) => setTimeout(r, 1000));
  lastStep = Math.floor(Date.now() / 30_000);
  return totp(secret);
}

async function login(page: Page, password: string): Promise<void> {
  await pace("bff-login");
  await page.goto("/account");
  await page.waitForURL(/\/login\?interaction_id=/);
  await pace("login");
  await page.getByLabel("Correo electrónico").fill(EMAIL);
  await page.getByLabel("Contraseña").fill(password);
  await page.getByRole("button", { name: "Ingresar", exact: true }).click();
  const later = page.getByRole("button", { name: "Más tarde" });
  const mfa = page.getByRole("heading", {
    name: /Verificación en dos pasos|Confirmá tu identidad/,
  });
  const me = page.getByRole("heading", { level: 1, name: "Mi cuenta" });
  await expect(later.or(me).or(mfa)).toBeVisible();
  if (await later.isVisible()) await later.click();
}

test.beforeAll(async ({ request }) => {
  // Deja la cuenta con una contraseña conocida sin depender del recorrido anterior (si falló).
  const token = issueToken(EMAIL, "password_reset");
  const res = await request.post("/v1/tenants/demo/password-reset/confirm", {
    data: { token, password: PASSWORD },
    headers: { Origin: BASE },
  });
  expect(res.status()).toBeLessThan(300);
});

test("Mi cuenta: perfil, términos, seguridad, sesiones y contraseña", async ({ page }) => {
  const p = probe(page);
  await login(page, PASSWORD);
  await expect(page.getByRole("heading", { level: 1, name: "Mi cuenta" })).toBeVisible();
  await settle(page);
  await shot(page, "mi-cuenta");
  await page.getByLabel("Nombre para mostrar").fill("Walk Tester");
  await page.getByRole("button", { name: "Guardar nombre" }).click();
  await expect(page.getByRole("status").first()).toBeVisible();
  await shot(page, "mi-cuenta-nombre-guardado");
  await expect(page.getByRole("heading", { name: "Términos aceptados" })).toBeVisible();
  const sessions = page.getByRole("list", { name: "Sesiones abiertas" });
  await expect(sessions.getByText(/esta sesión/)).toHaveCount(1);
  await p.check("mi cuenta", { allowHttp: [PUBLIC_401] });
});

test("Mi cuenta: enrolar TOTP, códigos de recuperación, step-up y cambio de contraseña", async ({
  page,
}) => {
  const p = probe(page);
  await login(page, PASSWORD);
  await page.getByRole("button", { name: "App autenticadora" }).click();
  secret = (await page.locator("code").first().textContent()) ?? "";
  expect(secret).toMatch(/^[A-Z2-7]{16,}$/);
  await shot(page, "mi-cuenta-enrolar-totp");
  await page.getByRole("textbox", { name: "Código", exact: true }).fill(totp(secret));
  lastStep = Math.floor(Date.now() / 30_000);
  await page.getByRole("button", { name: "Confirmar" }).click();
  const codes = page.getByRole("list", { name: "Códigos de recuperación" });
  await expect(codes.getByRole("listitem")).toHaveCount(10);
  await shot(page, "mi-cuenta-codigos-recuperacion");
  await page.getByRole("button", { name: "Ya los guardé, continuar" }).click();
  await expect(page.getByRole("list", { name: "Métodos de verificación activos" })).toContainText(
    "App autenticadora",
  );
  await shot(page, "mi-cuenta-mfa-activo");
  // Con un factor activo, cambiar la contraseña exige step-up.
  await page.getByLabel("Contraseña actual").fill(PASSWORD);
  await page.getByLabel("Contraseña nueva").fill(NEXT_PASSWORD);
  await pace("password");
  await page.getByRole("button", { name: "Cambiar contraseña" }).click();
  await expect(page.getByRole("region", { name: "Confirmá tu identidad" })).toBeVisible();
  await shot(page, "mi-cuenta-stepup-requerido");
  await page.getByRole("button", { name: "Verificar de nuevo" }).click();
  await expect(page).toHaveURL(/\/stepup\?interaction_id=/);
  await shot(page, "stepup");
  await page.getByRole("textbox", { name: "Código", exact: true }).fill(await freshCode());
  await pace("mfa");
  await page.getByRole("button", { name: "Verificar" }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Mi cuenta" })).toBeVisible();
  await page.getByLabel("Contraseña actual").fill(PASSWORD);
  await page.getByLabel("Contraseña nueva").fill(NEXT_PASSWORD);
  await pace("password");
  await page.getByRole("button", { name: "Cambiar contraseña" }).click();
  await expect(page.getByRole("status").last()).toContainText("Cambiaste tu contraseña");
  await shot(page, "mi-cuenta-contrasena-cambiada");
  await p.check("mi cuenta mfa", { allowHttp: [PUBLIC_401, /^401 POST .*password/] });
});

test("segundo factor en el login siguiente, y logout", async ({ page }) => {
  const p = probe(page);
  await pace("bff-login");
  await page.goto("/account");
  await page.waitForURL(/\/login\?interaction_id=/);
  await pace("login");
  await page.getByLabel("Correo electrónico").fill(EMAIL);
  await page.getByLabel("Contraseña").fill(NEXT_PASSWORD);
  await page.getByRole("button", { name: "Ingresar", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Verificación en dos pasos" })).toBeVisible();
  await shot(page, "login-mfa-verificar");
  await page.getByRole("textbox", { name: "Código", exact: true }).fill(await freshCode());
  await pace("mfa");
  await page.getByRole("button", { name: "Verificar" }).click();
  const later = page.getByRole("button", { name: "Más tarde" });
  const me = page.getByRole("heading", { level: 1, name: "Mi cuenta" });
  await expect(later.or(me)).toBeVisible();
  if (await later.isVisible()) await later.click();
  await expect(me).toBeVisible();
  await page.getByRole("button", { name: "Cerrar sesión" }).click();
  await settle(page);
  await shot(page, "logout-mi-cuenta");
  await p.check("mfa login y logout", { allowHttp: [PUBLIC_401, /^4\d\d /] });
});
