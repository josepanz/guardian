// Operaciones de la consola reutilizadas por varios recorridos (alta de clientes OAuth por pantalla,
// interruptor "Incluir eliminados", confirmación de borrado).
import { expect, type Locator, type Page } from "@playwright/test";
import { act } from "./admin";
import { settle } from "./helpers";

export interface OAuthClientSpec {
  readonly name: string;
  readonly kind: "public" | "confidential";
  readonly app: "web" | "native";
  readonly method: "none" | "client_secret_basic" | "client_secret_post" | "private_key_jwt";
  /** Nombres cortos como los muestra la pantalla: authorization_code, refresh_token, ... */
  readonly grants: readonly string[];
  readonly redirects?: readonly string[];
  readonly origins?: readonly string[];
  readonly scopes?: string;
  /** Audiencias (recursos) que el cliente puede pedir; sin ellas no emite tokens. */
  readonly audiences?: readonly string[];
  readonly consent?: boolean;
  readonly trusted?: boolean;
}

const ALL_GRANTS = [
  "authorization_code",
  "refresh_token",
  "client_credentials",
  "token-exchange",
  "jwt-bearer",
  "device_code",
];

/** Crea un cliente OAuth por la pantalla y devuelve su secreto (solo si es confidencial). */
export async function createOAuthClient(
  page: Page,
  spec: OAuthClientSpec,
): Promise<string | undefined> {
  await page.goto("/oauth-clients");
  await expect(page.getByRole("heading", { name: "Nuevo cliente" })).toBeVisible();
  const fillForm = async (): Promise<void> => {
    await page.getByLabel("Nombre del cliente", { exact: true }).fill(spec.name);
    await page.getByRole("combobox", { name: "Tipo de aplicación" }).selectOption(spec.app);
    await page.getByRole("combobox", { name: "Tipo de cliente" }).selectOption(spec.kind);
    await page
      .getByRole("combobox", { name: "Autenticación en el token endpoint" })
      .selectOption(spec.method);
    for (const g of ALL_GRANTS) {
      await page.getByLabel(g, { exact: true }).setChecked(spec.grants.includes(g));
    }
    await page
      .getByLabel("Redirect URIs (una por línea)", { exact: true })
      .fill((spec.redirects ?? []).join("\n"));
    await page.getByLabel(/^Orígenes permitidos para CORS/).fill((spec.origins ?? []).join("\n"));
    await page.getByLabel(/^Scopes \(separados/).fill(spec.scopes ?? "");
    await page
      .getByLabel("Audiencias (una por línea)", { exact: true })
      .fill((spec.audiences ?? []).join("\n"));
    await page
      .getByLabel("Pedir consentimiento", { exact: true })
      .setChecked(spec.consent === true);
    if (spec.trusted === true) {
      await page.getByLabel(/^Cliente propio de confianza/).check();
    }
  };
  let secret: string | undefined;
  await act(page, async () => {
    await fillForm();
    await page.getByRole("button", { name: "Crear cliente" }).click();
    await expect(
      page
        .getByRole("status")
        .filter({ hasText: /Cliente creado/ })
        .or(page.getByRole("alert")),
    ).toBeVisible({ timeout: 8000 });
  });
  await expect(page.getByRole("status").filter({ hasText: /Cliente creado/ })).toBeVisible();
  const once = page.getByRole("region", { name: "Secreto del cliente" });
  if (await once.isVisible().catch(() => false)) {
    secret = (await once.getByTestId("secret-value").first().textContent()) ?? undefined;
    await once.getByRole("button", { name: "Ya lo guardé" }).click();
  }
  return secret;
}

export async function includeDeleted(page: Page, on: boolean): Promise<void> {
  await page.getByRole("checkbox", { name: "Incluir eliminados" }).setChecked(on);
}

/**
 * Botón de una fila por su nombre accesible. Las listas de la consola son paginadas ("Cargar más"): con
 * datos de corridas previas la fila buscada puede no estar en la primera página, así que se pulsa
 * "Cargar más" hasta que aparezca y recién entonces se devuelve el locator.
 */
export async function rowButton(
  page: Page,
  name: string,
  exact = false,
  maxPages = 300,
): Promise<Locator> {
  const target = page.getByRole("button", { name, exact });
  // Con miles de filas (datos de corridas previas) las consultas por rol son lentas: se busca con un
  // selector de texto (una sola pasada por el DOM) y el locator por rol se devuelve al final.
  const text = JSON.stringify(name);
  const probe = page
    .locator(exact ? `button[aria-label=${text}]` : `button[aria-label*=${text}]`)
    .or(page.locator(exact ? `button:text-is(${text})` : `button:has-text(${text})`));
  // tras una acción la lista se recarga desde la primera página: se espera a que termine
  await page.waitForLoadState("networkidle").catch(() => undefined);
  await page.waitForTimeout(600);
  let idle = 0;
  for (let i = 0; i < maxPages * 4 && idle < 8; i += 1) {
    if ((await probe.count()) > 0) break;
    const more = page.locator('button:text-is("Cargar más")');
    if ((await more.count()) === 0) {
      // mientras la lista carga, el botón desaparece un momento: se espera antes de darla por agotada
      idle += 1;
      await page.waitForTimeout(600);
      continue;
    }
    idle = 0;
    await more.first().dispatchEvent("click");
    await page.waitForTimeout(400);
  }
  // la lista termina de renderizar antes de devolver el botón (si no, el click lo ve desmontarse)
  await page.waitForLoadState("networkidle").catch(() => undefined);
  await page.waitForTimeout(500);
  return target;
}

/** Pulsa "Cargar más" hasta agotar la lista. */
export async function revealAll(page: Page, maxPages = 60): Promise<void> {
  for (let i = 0; i < maxPages; i += 1) {
    const more = page.getByRole("button", { name: "Cargar más" });
    if (!(await more.isVisible().catch(() => false))) return;
    await more.click();
    await page.waitForLoadState("networkidle").catch(() => undefined);
  }
}

/** Pulsa el botón de borrado y confirma. */
export async function confirmDelete(page: Page, buttonName: string): Promise<void> {
  await (await rowButton(page, buttonName, true)).dispatchEvent("click");
  await page.getByRole("button", { name: "Confirmar" }).click();
}

/**
 * Borra de una pantalla todo lo que dejaron corridas viejas con prefijo walk: busca la primera fila que
 * calce (`open` abre antes el detalle de la fila), pulsa su botón de borrado y confirma, hasta que no
 * queden. Una fila que no se puede borrar (p. ej. 409 por dependencias) se intenta una sola vez y se
 * salta. Devuelve cuántas borró.
 */
export async function sweepRows(
  page: Page,
  path: string,
  button: RegExp,
  open?: RegExp,
): Promise<number> {
  let removed = 0;
  const tried = new Set<string>();
  const labelOf = async (b: Locator): Promise<string> =>
    (await b.getAttribute("aria-label")) ?? (await b.innerText());
  const next = async (): Promise<Locator | undefined> => {
    for (let m = 0; m < 400; m += 1) {
      for (const b of await page.getByRole("button", { name: open ?? button }).all()) {
        if (!tried.has(await labelOf(b))) return b;
      }
      const more = page.getByRole("button", { name: "Cargar más" });
      if (!(await more.isVisible().catch(() => false))) return undefined;
      await more.click();
      await settle(page, 200);
    }
    return undefined;
  };
  for (let i = 0; i < 3000; i += 1) {
    await page.goto(path);
    await settle(page, 600);
    const target = await next();
    if (target === undefined) break;
    tried.add(await labelOf(target));
    await act(page, async () => {
      await target.click();
      if (open !== undefined) await page.getByRole("button", { name: button }).first().click();
      await page.getByRole("button", { name: "Confirmar" }).click();
      await page.waitForLoadState("networkidle").catch(() => undefined);
    });
    removed += 1;
  }
  return removed;
}
