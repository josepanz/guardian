// "Mi cuenta" de login-ui sobre la sesión BFF REAL (cookies HttpOnly, sin tokens en JS): login por el
// BFF del servidor (PKCE y state en cookie), enrolar una app autenticadora (TOTP) con los códigos de
// recuperación mostrados una vez, step-up (RFC 9470: con un factor activo, cambiar la contraseña pide
// MFA y manda a reautenticar) y gestión de sesiones. Usa el usuario de prueba del bootstrap.
import { expect, test, type Page } from "@playwright/test";
import { ACCOUNT_EMAIL, E2E_PASSWORD, fillLogin, totp } from "./helpers";

test.describe.configure({ mode: "serial" });

const NEW_PASSWORD = "Otra-contraseña-larga-0002";
const ME = (page: Page) => page.getByRole("heading", { level: 1, name: "Mi cuenta" });

// El estado se comparte entre los tests de este archivo (modo serial, un solo worker).
let recoveryCodes: string[] = [];

async function loginWithRecoveryCode(page: Page, code: string): Promise<void> {
  await page.goto("/account");
  await fillLogin(page, ACCOUNT_EMAIL, E2E_PASSWORD);
  await expect(page.getByRole("heading", { name: "Verificación en dos pasos" })).toBeVisible();
  await page.getByRole("button", { name: "Elegir otro método" }).click();
  await page.getByRole("button", { name: "Usar un código de recuperación" }).click();
  await page.getByLabel("Código de recuperación").fill(code);
  await page.getByRole("button", { name: "Verificar" }).click();
  await expect(ME(page)).toBeVisible();
}

async function changePassword(page: Page, current: string, next: string): Promise<void> {
  await page.getByLabel("Contraseña actual").fill(current);
  await page.getByLabel("Contraseña nueva").fill(next);
  await page.getByRole("button", { name: "Cambiar contraseña" }).click();
}

test("inicia sesión por el BFF sin tokens en JS, enrola una app autenticadora y pasa por step-up para cambiar la contraseña", async ({
  page,
  context,
}) => {
  await page.goto("/account");
  await fillLogin(page, ACCOUNT_EMAIL, E2E_PASSWORD);
  await expect(ME(page)).toBeVisible();
  await expect(page.getByText(ACCOUNT_EMAIL)).toBeVisible();
  await expect(
    page.getByText("Todavía no configuraste ningún método de verificación."),
  ).toBeVisible();

  // Cero tokens en JavaScript: nada en el almacenamiento y las cookies de sesión son HttpOnly.
  const storage = await page.evaluate(() => ({
    local: window.localStorage.length,
    session: window.sessionStorage.length,
    cookie: document.cookie,
  }));
  expect(storage.local).toBe(0);
  expect(storage.session).toBe(0);
  expect(storage.cookie).not.toContain("gdn_at");
  expect(storage.cookie).not.toContain("gdn_rt");
  const cookies = await context.cookies();
  expect(cookies.find((c) => c.name === "__Host-gdn_at")).toMatchObject({
    httpOnly: true,
    secure: true,
    sameSite: "Strict",
  });
  expect(cookies.find((c) => c.name === "__Secure-gdn_rt")).toMatchObject({
    httpOnly: true,
    secure: true,
    path: "/oauth2/token",
  });

  // Enrolar TOTP: el servidor entrega el secreto y, al confirmar, los códigos de recuperación UNA vez.
  await page.getByRole("button", { name: "App autenticadora" }).click();
  const secret = (await page.locator("code").first().textContent()) ?? "";
  expect(secret).toMatch(/^[A-Z2-7]{16,}$/);
  await page.getByRole("textbox", { name: "Código", exact: true }).fill(totp(secret));
  await page.getByRole("button", { name: "Confirmar" }).click();
  const codes = page.getByRole("list", { name: "Códigos de recuperación" });
  await expect(codes.getByRole("listitem")).toHaveCount(10);
  recoveryCodes = (await codes.getByRole("listitem").allTextContents()).map((c) => c.trim());
  expect(new Set(recoveryCodes).size).toBe(10);
  await page.getByRole("button", { name: "Ya los guardé, continuar" }).click();
  await expect(codes).toHaveCount(0);
  await expect(page.getByRole("list", { name: "Métodos de verificación activos" })).toContainText(
    "App autenticadora",
  );
  await expect(page.getByText("Códigos sin usar: 10.")).toBeVisible();
  await page.reload();
  await expect(page.getByText("Códigos sin usar: 10.")).toBeVisible();
  await expect(page.locator(".recovery-codes")).toHaveCount(0); // los códigos no vuelven a mostrarse

  // Step-up: la sesión es de solo contraseña (acr 1) pero ya hay un factor activo, así que cambiar la
  // contraseña exige MFA. El servidor responde 401 insufficient_user_authentication y la UI ofrece
  // reautenticar pidiendo acr_values y max_age.
  await changePassword(page, E2E_PASSWORD, NEW_PASSWORD);
  await expect(page.getByRole("region", { name: "Confirmá tu identidad" })).toBeVisible();
  await page.getByRole("button", { name: "Verificar de nuevo" }).click();
  await expect(page).toHaveURL(/\/stepup\?interaction_id=/);
  await expect(
    page.getByRole("heading", { level: 1, name: "Confirmá tu identidad" }),
  ).toBeVisible();
  // El paso actual ya se usó al enrolar: el siguiente (dentro de la tolerancia de ±1) sirve.
  await page
    .getByRole("textbox", { name: "Código", exact: true })
    .fill(totp(secret, Date.now() + 30_000));
  await page.getByRole("button", { name: "Verificar" }).click();
  await expect(ME(page)).toBeVisible();

  // Ya con MFA y autenticación fresca, el cambio funciona; y se restaura la contraseña de prueba.
  await changePassword(page, E2E_PASSWORD, NEW_PASSWORD);
  await expect(page.getByRole("status")).toContainText("Cambiaste tu contraseña");
  await changePassword(page, NEW_PASSWORD, E2E_PASSWORD);
  await expect(page.getByRole("status")).toContainText("Cambiaste tu contraseña");
});

test("sesiones: se listan y al cerrar las demás la otra sesión pierde el acceso", async ({
  page,
  browser,
}) => {
  const other = await browser.newContext({ baseURL: "http://localhost:5174", locale: "es-AR" });
  const second = await other.newPage();
  await loginWithRecoveryCode(second, recoveryCodes[0] ?? "");
  expect((await second.request.get("http://localhost:5174/v1/me")).status()).toBe(200);

  await loginWithRecoveryCode(page, recoveryCodes[1] ?? "");
  const list = page.getByRole("list", { name: "Sesiones abiertas" });
  await expect(list.getByText(/esta sesión/)).toHaveCount(1);
  expect(await list.getByRole("listitem").count()).toBeGreaterThanOrEqual(2);
  await page.getByRole("button", { name: "Cerrar las demás sesiones" }).click();
  await expect(page.getByRole("status")).toContainText("Cerramos la sesión");
  await expect(list.getByRole("listitem")).toHaveCount(1);

  // La otra sesión quedó revocada: su access token ya no sirve.
  expect((await second.request.get("http://localhost:5174/v1/me")).status()).toBe(401);
  await other.close();
});
