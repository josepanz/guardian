// Consentimiento (authorize real hasta la pantalla de consentimiento, el code y el canje por token,
// y la negativa) y device flow completo (device_authorization -> /device -> aprobar/rechazar -> token).
import { createHash, randomBytes } from "node:crypto";
import { createServer, type Server } from "node:http";
import { type Page } from "@playwright/test";
import { expect, test } from "./support/fixtures";
import { loginAdmin } from "./support/admin";
import { createOAuthClient, rowButton } from "./support/admin-ui";
import { WIDTHS, audit } from "./support/responsive";
import { BASE, DEMO_PASSWORD, RUN_ID, pace, probe, settle, shot } from "./support/helpers";

const CALLBACK = "http://127.0.0.1:4002/callback";
const NAME = `walk-consent-${RUN_ID}`;
let clientId = "";
const noop = { allowHttp: [/^4\d\d /] };

let callbackServer: Server;

test.beforeAll(async ({ browser }) => {
  // El `redirect_uri` del cliente es un receptor local (la redirección del servidor es un 302 de
  // navegación: más fiable un servidor real que interceptar la ruta).
  callbackServer = createServer((_req, res) => {
    res.writeHead(200, { "content-type": "text/html" }).end("<p>callback</p>");
  });
  await new Promise<void>((resolve) => callbackServer.listen(4002, "127.0.0.1", resolve));
  const { context, page } = await loginAdmin(browser);
  await createOAuthClient(page, {
    name: NAME,
    kind: "public",
    app: "web",
    method: "none",
    grants: ["authorization_code", "refresh_token", "device_code"],
    redirects: [CALLBACK],
    scopes: "openid profile",
    audiences: ["https://api.example.com"],
    consent: true,
  });
  const cell = page
    .getByRole("row", { name: new RegExp(NAME) })
    .locator("code")
    .first();
  clientId = ((await cell.textContent()) ?? "").trim();
  expect(clientId).not.toBe("");
  await context.close();
});

test.afterAll(async ({ browser }) => {
  callbackServer.close();
  // limpieza: elimina el cliente del recorrido
  const { context, page } = await loginAdmin(browser);
  await page.goto("/oauth-clients");
  await (await rowButton(page, `Eliminar cliente ${NAME}`, true)).dispatchEvent("click");
  await page.getByRole("button", { name: "Confirmar" }).click();
  await context.close();
});

const b64u = (b: Buffer): string => b.toString("base64url");

function pkce(): { verifier: string; challenge: string } {
  const verifier = b64u(randomBytes(32));
  return { verifier, challenge: b64u(createHash("sha256").update(verifier).digest()) };
}

/** Pasa por login-ui (login, términos, aviso) hasta que `done` (consent o callback) se cumple. */
async function signIn(page: Page, email: string, until: () => Promise<boolean>): Promise<void> {
  await page.getByLabel("Correo electrónico").fill(email);
  await page.getByLabel("Contraseña").fill(DEMO_PASSWORD());
  await pace("login");
  await page.getByRole("button", { name: "Ingresar", exact: true }).click();
  for (let i = 0; i < 6 && !(await until()); i++) {
    const terms = page.getByLabel(/Acepto/);
    const later = page.getByRole("button", { name: "Más tarde" });
    if (await terms.isVisible().catch(() => false)) {
      await terms.check();
      await page.getByRole("button", { name: "Aceptar y continuar" }).click();
    } else if (await later.isVisible().catch(() => false)) {
      await later.click();
    }
    await page.waitForTimeout(500);
  }
}

async function authorize(page: Page, challenge: string, state: string): Promise<void> {
  const url = new URL("/oauth2/authorize", BASE);
  url.search = new URLSearchParams({
    response_type: "code",
    client_id: clientId,
    redirect_uri: CALLBACK,
    scope: "openid profile",
    state,
    code_challenge: challenge,
    code_challenge_method: "S256",
  }).toString();
  await pace("authorize");
  await page.goto(url.toString());
}

function stubCallback(_page: Page): Promise<void> {
  return Promise.resolve(); // el receptor local de 4002 atiende el callback
}

test("consentimiento: authorize -> login -> pantalla de consentimiento -> permitir -> code -> token", async ({
  page,
}) => {
  const p = probe(page);
  await stubCallback(page);
  const { verifier, challenge } = pkce();
  await authorize(page, challenge, "st-allow");
  await page.waitForURL(/\/login\?interaction_id=/);
  const consent = page.getByRole("heading", { name: "Autorizar acceso" });
  const back = (): Promise<boolean> => Promise.resolve(page.url().startsWith(CALLBACK));
  await signIn(
    page,
    "ana.gomez@example.com",
    async () => (await consent.isVisible().catch(() => false)) || (await back()),
  );
  await expect(consent).toBeVisible();
  await expect(page.getByText(NAME).first()).toBeVisible();
  await expect(page.getByText("Permisos solicitados")).toBeVisible();
  await shot(page, "consentimiento");
  // responsive de la pantalla de consentimiento en los 3 anchos
  for (const w of WIDTHS) {
    await page.setViewportSize({ width: w.width, height: w.height });
    await audit(page, "consentimiento", w);
  }
  await page.setViewportSize({ width: 1366, height: 900 });
  await page.getByRole("button", { name: "Permitir" }).click();
  await page.waitForURL((u) => u.toString().startsWith(CALLBACK));
  const cb = new URL(page.url());
  expect(cb.searchParams.get("state")).toBe("st-allow");
  const code = cb.searchParams.get("code");
  expect(code).toBeTruthy();
  const token = await page.request.post("/oauth2/token", {
    form: {
      grant_type: "authorization_code",
      code: code ?? "",
      redirect_uri: CALLBACK,
      client_id: clientId,
      code_verifier: verifier,
    },
  });
  expect(token.status()).toBe(200);
  const body = (await token.json()) as { access_token?: string; id_token?: string };
  expect(body.access_token?.split(".")).toHaveLength(3);
  expect(body.id_token).toBeTruthy();
  await p.check("consentimiento permitir", noop);
});

test("consentimiento: denegar vuelve al cliente con access_denied", async ({ page }) => {
  const p = probe(page);
  await stubCallback(page);
  await authorize(page, pkce().challenge, "st-deny");
  await page.waitForURL(/\/login\?interaction_id=/);
  const consent = page.getByRole("heading", { name: "Autorizar acceso" });
  await signIn(page, "bruno.diaz@example.com", async () => consent.isVisible().catch(() => false));
  await expect(consent).toBeVisible();
  await page.getByRole("button", { name: "Denegar" }).click();
  await page.waitForURL((u) => u.toString().startsWith(CALLBACK));
  const cb = new URL(page.url());
  expect(cb.searchParams.get("error")).toBe("access_denied");
  expect(cb.searchParams.get("state")).toBe("st-deny");
  expect(cb.searchParams.get("code")).toBeNull();
  await p.check("consentimiento denegar", noop);
});

async function startDevice(page: Page): Promise<{ deviceCode: string; userCode: string }> {
  const res = await page.request.post("/oauth2/device_authorization", {
    form: { client_id: clientId, scope: "openid profile" },
  });
  expect(res.status()).toBe(200);
  const body = (await res.json()) as {
    device_code: string;
    user_code: string;
    verification_uri: string;
  };
  expect(body.user_code).toMatch(/^[A-Z0-9-]{8,}$/);
  return { deviceCode: body.device_code, userCode: body.user_code };
}

const DEVICE = "urn:ietf:params:oauth:grant-type:device_code";

test("device flow: código -> /device -> login -> aprobar -> el dispositivo obtiene el token", async ({
  page,
}) => {
  const p = probe(page);
  const { deviceCode, userCode } = await startDevice(page);
  // Antes de aprobar el dispositivo espera.
  const pending = await page.request.post("/oauth2/token", {
    form: { grant_type: DEVICE, device_code: deviceCode, client_id: clientId },
  });
  expect(pending.status()).toBe(400);
  expect(((await pending.json()) as { error: string }).error).toBe("authorization_pending");
  await page.goto("/device");
  await page.getByLabel("Código del dispositivo").fill(userCode);
  await page.getByRole("button", { name: "Continuar" }).click();
  await page.waitForURL(/\/login\?interaction_id=/);
  const consent = page.getByRole("heading", { name: "Autorizar acceso" });
  const done = page.getByRole("heading", { name: "Dispositivo conectado" });
  await signIn(
    page,
    "carla.ruiz@example.com",
    async () =>
      (await consent.isVisible().catch(() => false)) || (await done.isVisible().catch(() => false)),
  );
  await shot(page, "device-consentimiento");
  if (await consent.isVisible()) await page.getByRole("button", { name: "Permitir" }).click();
  await expect(done).toBeVisible();
  await shot(page, "device-conectado");
  // El dispositivo obtiene el token (respeta el intervalo de polling).
  let token: { access_token?: string } = {};
  for (let i = 0; i < 6; i++) {
    const r = await page.request.post("/oauth2/token", {
      form: { grant_type: DEVICE, device_code: deviceCode, client_id: clientId },
    });
    if (r.status() === 200) {
      token = (await r.json()) as { access_token?: string };
      break;
    }
    await page.waitForTimeout(2500);
  }
  expect(token.access_token?.split(".")).toHaveLength(3);
  // Un solo canje.
  const again = await page.request.post("/oauth2/token", {
    form: { grant_type: DEVICE, device_code: deviceCode, client_id: clientId },
  });
  expect(again.status()).toBe(400);
  await p.check("device aprobar", noop);
});

test("device flow: rechazar la conexión deja al dispositivo con access_denied", async ({
  page,
}) => {
  const p = probe(page);
  const { deviceCode, userCode } = await startDevice(page);
  await page.goto("/device");
  await page.getByLabel("Código del dispositivo").fill(userCode);
  await page.getByRole("button", { name: "Continuar" }).click();
  await page.waitForURL(/\/login\?interaction_id=/);
  const consent = page.getByRole("heading", { name: "Autorizar acceso" });
  await signIn(page, "bruno.diaz@example.com", async () => consent.isVisible().catch(() => false));
  await page.getByRole("button", { name: "Denegar" }).click();
  await expect(page.getByRole("heading", { name: "Conexión rechazada" })).toBeVisible();
  await shot(page, "device-rechazado");
  const r = await page.request.post("/oauth2/token", {
    form: { grant_type: DEVICE, device_code: deviceCode, client_id: clientId },
  });
  expect(((await r.json()) as { error: string }).error).toBe("access_denied");
  await settle(page);
  await p.check("device rechazar", noop);
});
