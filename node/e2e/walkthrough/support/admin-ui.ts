// Operaciones de la consola reutilizadas por varios recorridos (alta de clientes OAuth por pantalla,
// interruptor "Incluir eliminados", confirmación de borrado).
import { expect, type Page } from "@playwright/test";
import { act } from "./admin";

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

/** Pulsa el botón de borrado y confirma. */
export async function confirmDelete(page: Page, buttonName: string): Promise<void> {
  await page.getByRole("button", { name: buttonName, exact: true }).click();
  await page.getByRole("button", { name: "Confirmar" }).click();
}
