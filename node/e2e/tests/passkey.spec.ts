// Passkey de punta a punta con un autenticador virtual del navegador (CDP WebAuthn): se enrola desde
// "Mi cuenta" y después se entra SIN contraseña como primer factor (el tenant demo la habilita en el
// bootstrap). Sin hardware: el autenticador virtual guarda una credencial descubrible con verificación
// de usuario, como una passkey de plataforma.
import { createHash, randomBytes } from "node:crypto";
import { expect, test } from "@playwright/test";
import { E2E_PASSWORD, PASSKEY_EMAIL, fillLogin } from "./helpers";

const REDIRECT = "http://localhost:5173/callback";

test("enrola una passkey en Mi cuenta y entra sin contraseña", async ({ page, context }) => {
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });

  await page.goto("/account");
  await fillLogin(page, PASSKEY_EMAIL, E2E_PASSWORD);
  await expect(page.getByRole("heading", { level: 1, name: "Mi cuenta" })).toBeVisible();
  await expect(page.getByText(/entrar sin contraseña con una passkey/)).toBeVisible();
  await page.getByRole("button", { name: "Llave de seguridad o passkey" }).click();
  await page.getByLabel("Nombre (opcional)").fill("Passkey de prueba");
  await page.getByRole("button", { name: "Registrar llave o passkey" }).click();
  await expect(
    page.getByRole("heading", { name: "Guardá tus códigos de recuperación" }),
  ).toBeVisible();
  await page.getByRole("button", { name: "Ya los guardé, continuar" }).click();
  await expect(page.getByRole("list", { name: "Métodos de verificación activos" })).toContainText(
    "Passkey de prueba",
  );
  // Login sin contraseña: authorize (PKCE) -> pantalla con el botón de passkey -> redirect del cliente.
  const verifier = randomBytes(32).toString("base64url");
  const q = new URLSearchParams({
    response_type: "code",
    client_id: "demo-spa",
    redirect_uri: REDIRECT,
    scope: "openid profile email",
    state: "st-passkey",
    nonce: randomBytes(8).toString("hex"),
    code_challenge: createHash("sha256").update(verifier).digest("base64url"),
    code_challenge_method: "S256",
  });
  // Sin cookies (sin SSO): hace falta autenticarse; la passkey sigue en el autenticador virtual.
  await context.clearCookies();
  const fresh = page;
  await fresh.goto(`http://localhost:3000/oauth2/authorize?${q.toString()}`);
  const resume = fresh.waitForResponse((r) => r.url().includes("/oauth2/authorize/resume"));
  await fresh.getByRole("button", { name: "Ingresar con una passkey" }).click();
  const approve = fresh.getByRole("button", { name: "Permitir" });
  let response = await Promise.race([
    resume,
    approve.waitFor({ state: "visible", timeout: 15_000 }).then(() => undefined),
  ]);
  if (response === undefined) {
    const next = fresh.waitForResponse((r) => r.url().includes("/oauth2/authorize/resume"));
    await approve.click();
    response = await next;
  }
  const url = new URL(response.headers().location ?? "");
  expect(`${url.origin}${url.pathname}`).toBe(REDIRECT);
  expect(url.searchParams.get("state")).toBe("st-passkey");
  expect(url.searchParams.get("code")).toMatch(/\S{16,}/);
});
