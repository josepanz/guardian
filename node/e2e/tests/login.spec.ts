// Flujo de login hospedado en el navegador: authorize (PKCE) -> login-ui -> credenciales -> consentimiento
// -> redirect del cliente con `code`. Usa el seed demo (cliente SPA `demo-spa`, admin con la contrasena
// de desarrollo). El redirect_uri apunta a un origen que NO existe: se lee el Location del 302.
import { createHash, randomBytes } from "node:crypto";
import { expect, test } from "@playwright/test";

const REDIRECT = "http://localhost:5173/callback";
const EMAIL = process.env.SEED_ADMIN_EMAIL ?? "admin@example.com";
const PASSWORD = process.env.SEED_ADMIN_PASSWORD ?? "ChangeMe-dev-only-0001";

function authorizeUrl(state: string): string {
  const verifier = randomBytes(32).toString("base64url");
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  const q = new URLSearchParams({
    response_type: "code",
    client_id: "demo-spa",
    redirect_uri: REDIRECT,
    scope: "openid profile email",
    state,
    nonce: randomBytes(8).toString("hex"),
    code_challenge: challenge,
    code_challenge_method: "S256",
  });
  return `http://localhost:3000/oauth2/authorize?${q.toString()}`;
}

test("login correcto termina en el redirect del cliente con code y state", async ({ page }) => {
  await page.goto(authorizeUrl("st-ok"));
  await expect(page.getByRole("heading", { name: "Iniciar sesión" })).toBeVisible();
  await page.getByLabel("Correo electrónico").fill(EMAIL);
  await page.getByLabel("Contraseña").fill(PASSWORD);
  // El servidor responde al `resume` con un 302 al redirect_uri: se lee el Location (el origen del
  // redirect no existe, asi que no se sigue la navegacion).
  const resume = page.waitForResponse((r) => r.url().includes("/oauth2/authorize/resume"));
  await page.getByRole("button", { name: "Ingresar", exact: true }).click();
  const approve = page.getByRole("button", { name: "Permitir" });
  let response = await Promise.race([
    resume,
    approve.waitFor({ state: "visible", timeout: 15_000 }).then(() => undefined),
  ]);
  if (response === undefined) {
    // Consentimiento: se aprueba y el `resume` ocurre despues.
    const next = page.waitForResponse((r) => r.url().includes("/oauth2/authorize/resume"));
    await approve.click();
    response = await next;
  }
  const location = response.headers().location;
  expect(location).toBeDefined();
  const url = new URL(location ?? "");
  expect(`${url.origin}${url.pathname}`).toBe(REDIRECT);
  expect(url.searchParams.get("state")).toBe("st-ok");
  expect(url.searchParams.get("code")).toMatch(/\S{16,}/);
});

test("contrasena incorrecta muestra un error generico y no redirige", async ({ page }) => {
  await page.goto(authorizeUrl("st-bad"));
  await page.getByLabel("Correo electrónico").fill(EMAIL);
  await page.getByLabel("Contraseña").fill("una-clave-incorrecta-123");
  await page.getByRole("button", { name: "Ingresar", exact: true }).click();
  await expect(page.getByText("Correo o contraseña incorrectos.")).toBeVisible();
  expect(page.url()).not.toContain("localhost:5173");
});

test("la pagina de login declara una CSP estricta sin unsafe-inline", async ({ page }) => {
  await page.goto(authorizeUrl("st-csp"));
  // La CSP viaja como cabecera (en producción la arma nginx; `vite preview` emula lo mismo).
  const response = await page.request.get(page.url());
  const csp = response.headers()["content-security-policy"];
  expect(csp).toContain("script-src 'self'");
  expect(csp).not.toContain("unsafe-inline");
  expect(csp).not.toContain("unsafe-eval");
});
