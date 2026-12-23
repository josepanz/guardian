// Atributos extensibles (oleada 22), de punta a punta: la consola define campos por entidad (persona, rol),
// valida las definiciones en el formulario, la ficha de la persona genera el formulario y valida por campo,
// la auditoría de datos muestra el diff con el dato personal enmascarado, y "Mi cuenta" (login-ui) deja
// editar solo lo `editableBy: self`. Se borra y restaura una definición y todo se limpia al final.
// Límite de la demo: sin GUARDIAN_MAPPED_CLAIMS_ALLOWED no se puede declarar un claim (se prueba el rechazo
// y queda ⏳ la emisión de `ext` en el token).
import { type BrowserContext, type Page } from "@playwright/test";
import { expect, test } from "./support/fixtures";
import { act, loginAdmin } from "./support/admin";
import { confirmDelete, includeDeleted, rowButton, sweepRows } from "./support/admin-ui";
import { WIDTHS, audit } from "./support/responsive";
import { RUN_ID, pace, probe, settle, shot, type Probe } from "./support/helpers";

const EMAIL = `walk.attr.${RUN_ID}@example.com`;
const PASSWORD = "Walkthrough-attr-2026-ggg";
const ROLE = `walk-attr-${RUN_ID}`;
const K = {
  area: `walk_area_${RUN_ID}`,
  nivel: `walk_nivel_${RUN_ID}`,
  activo: `walk_activo_${RUN_ID}`,
  edad: `walk_edad_${RUN_ID}`,
  pais: `walk_pais_${RUN_ID}`,
  doc: `walk_doc_${RUN_ID}`,
  costo: `walk_costo_${RUN_ID}`,
} as const;
const noop = { allowHttp: [/^4\d\d /] };

let context: BrowserContext;
let page: Page;
let p: Probe;

interface DefSpec {
  readonly key: string;
  readonly label: string;
  readonly type: string;
  readonly required?: boolean;
  readonly options?: string;
  readonly maxLength?: string;
  readonly min?: string;
  readonly max?: string;
  readonly pattern?: string;
  readonly self?: boolean;
  readonly pii?: boolean;
}

async function selectEntity(entity: string): Promise<void> {
  await page.goto("/attributes");
  await expect(page.getByRole("heading", { level: 1, name: "Atributos" })).toBeVisible();
  await page
    .getByRole("combobox", { name: "Entidad", exact: true })
    .selectOption({ label: entity });
  await settle(page);
}

async function fillDef(d: DefSpec): Promise<void> {
  await page.getByLabel("Clave", { exact: true }).fill(d.key);
  await page.getByLabel("Etiqueta (ES)", { exact: true }).fill(`${d.label} es`);
  await page.getByLabel("Etiqueta (EN)", { exact: true }).fill(`${d.label} en`);
  await page.getByLabel("Etiqueta (PT)", { exact: true }).fill(`${d.label} pt`);
  await page.getByRole("combobox", { name: "Tipo", exact: true }).selectOption({ label: d.type });
  await page.getByLabel("Obligatorio", { exact: true }).setChecked(d.required === true);
  if (d.options !== undefined) await page.getByLabel("Opciones", { exact: true }).fill(d.options);
  if (d.maxLength !== undefined)
    await page.getByLabel("Largo máximo", { exact: true }).fill(d.maxLength);
  if (d.min !== undefined) await page.getByLabel("Mínimo", { exact: true }).fill(d.min);
  if (d.max !== undefined) await page.getByLabel("Máximo", { exact: true }).fill(d.max);
  if (d.pattern !== undefined)
    await page.getByLabel("Patrón (RE2)", { exact: true }).fill(d.pattern);
  if (d.self === true)
    await page.getByRole("combobox", { name: "Quién lo edita", exact: true }).selectOption("self");
  await page.getByLabel("Es un dato personal", { exact: true }).setChecked(d.pii === true);
}

async function createDef(d: DefSpec): Promise<void> {
  await act(page, async () => {
    await fillDef(d);
    await page.getByRole("button", { name: "Guardar campo" }).click();
    await expect(page.getByRole("status").filter({ hasText: /Campo creado/ })).toBeVisible({
      timeout: 8000,
    });
  });
  await expect(await rowButton(page, `Editar el campo ${d.key}`)).toBeVisible();
}

async function rejectedDef(d: DefSpec, message: RegExp, shotName: string): Promise<void> {
  await fillDef(d);
  await page.getByRole("button", { name: "Guardar campo" }).click();
  // un step-up no es un rechazo de la definición: se cumple y se repite
  await expect(
    page.getByRole("alert").or(page.getByRole("button", { name: "Verificar de nuevo" })),
  ).toBeVisible({ timeout: 8000 });
  await expect(page.getByRole("alert").filter({ hasText: message })).toBeVisible();
  await shot(page, shotName);
}

test.beforeAll(async ({ browser }) => {
  test.setTimeout(240_000);
  ({ context, page, p } = await loginAdmin(browser));
  // restos de corridas viejas (prefijo walk_) de esta pantalla
  await sweepRows(page, "/attributes", /^Eliminar el campo walk_/);
});

/** Borra una fila concreta si existe (sin recorrer toda la lista: se detiene en cuanto la encuentra). */
async function removeRow(
  path: string,
  open: string | undefined,
  del: string,
  entity?: string,
): Promise<void> {
  await page.goto(path);
  if (entity !== undefined) {
    await page
      .getByRole("combobox", { name: "Entidad", exact: true })
      .selectOption({ label: entity });
  }
  await settle(page, 300);
  const first = await rowButton(page, open ?? del, true);
  if (!(await first.isVisible().catch(() => false))) return;
  await act(page, async () => {
    await first.click();
    if (open !== undefined) await page.getByRole("button", { name: del, exact: true }).click();
    await page.getByRole("button", { name: "Confirmar" }).click();
    await settle(page, 300);
  });
}

test.afterAll(async () => {
  test.setTimeout(240_000);
  try {
    // personas y roles primero, después las definiciones de cada entidad
    await removeRow("/users", `Gestionar ${EMAIL}`, "Eliminar usuario");
    await removeRow("/roles", undefined, `Eliminar ${ROLE}`);
    for (const k of [K.area, K.nivel, K.activo, K.edad, K.pais, K.doc]) {
      await removeRow("/attributes", undefined, `Eliminar el campo ${k}`, "Personas (usuarios)");
    }
    await removeRow("/attributes", undefined, `Eliminar el campo ${K.costo}`, "Roles");
  } finally {
    await context.close();
  }
});

test("definir campos de persona: texto con largo y patrón, lista, sí/no, entero, propio y dato personal", async () => {
  await selectEntity("Personas (usuarios)");
  await shot(page, "atributos-lista-vacia");
  // la vista previa del formulario aparece al completar clave, tipo y etiquetas
  await fillDef({
    key: K.area,
    label: "Área walk",
    type: "Texto",
    maxLength: "20",
    pattern: "[a-z][a-z-]*",
  });
  await expect(page.getByRole("heading", { name: "Vista previa" })).toBeVisible();
  await shot(page, "atributos-nuevo-con-vista-previa");
  await page.getByRole("button", { name: "Guardar campo" }).click();
  await expect(
    page
      .getByRole("status")
      .filter({ hasText: /Campo creado/ })
      .or(page.getByRole("button", { name: "Verificar de nuevo" })),
  ).toBeVisible({ timeout: 8000 });
  if (await page.getByRole("button", { name: "Verificar de nuevo" }).isVisible()) {
    await act(page, async () => {
      await fillDef({
        key: K.area,
        label: "Área walk",
        type: "Texto",
        maxLength: "20",
        pattern: "[a-z][a-z-]*",
      });
      await page.getByRole("button", { name: "Guardar campo" }).click();
      await expect(page.getByRole("status").filter({ hasText: /Campo creado/ })).toBeVisible({
        timeout: 8000,
      });
    });
  }
  await createDef({
    key: K.nivel,
    label: "Nivel walk",
    type: "Lista de opciones",
    options: "junior\nsenior\nlead",
  });
  await createDef({ key: K.activo, label: "Activo walk", type: "Sí / No" });
  await createDef({ key: K.edad, label: "Edad walk", type: "Entero", min: "18", max: "99" });
  await createDef({
    key: K.pais,
    label: "País walk",
    type: "Texto",
    maxLength: "12",
    pattern: "[A-Za-z ]+",
    self: true,
  });
  await createDef({
    key: K.doc,
    label: "Documento walk",
    type: "Texto",
    maxLength: "20",
    pii: true,
  });
  await shot(page, "atributos-definiciones-persona");
  await p.check("atributos: definir persona", noop);
});

test("validaciones del formulario de definiciones: clave inválida, __proto__, reservada, claim reservado y claim no permitido", async () => {
  await selectEntity("Personas (usuarios)");
  const base = { label: "Rechazado walk", type: "Texto" } as const;
  await rejectedDef({ ...base, key: "Mala-Clave" }, /.+/, "atributos-error-clave-invalida");
  await rejectedDef({ ...base, key: "__proto__" }, /.+/, "atributos-error-proto");
  await rejectedDef({ ...base, key: "sub" }, /.+/, "atributos-error-clave-reservada");
  // claim: `sub` está reservado y un nombre libre no está en GUARDIAN_MAPPED_CLAIMS_ALLOWED (vacía en la demo)
  await fillDef({ ...base, key: `walk_claim_${RUN_ID}` });
  await page.getByLabel("Nombre del claim (opcional)", { exact: true }).fill("sub");
  await page.getByLabel("Scope que lo habilita", { exact: true }).fill("profile");
  await page.getByRole("button", { name: "Guardar campo" }).click();
  await expect(page.getByRole("alert")).toBeVisible({ timeout: 8000 });
  await shot(page, "atributos-error-claim-reservado");
  await page.getByLabel("Nombre del claim (opcional)", { exact: true }).fill("walk_dept");
  await page.getByRole("button", { name: "Guardar campo" }).click();
  await expect(page.getByRole("alert")).toBeVisible({ timeout: 8000 });
  await shot(page, "atributos-error-claim-no-permitido");
  // nada de esto debe haber creado un campo
  await expect(
    page.getByRole("button", { name: `Editar el campo walk_claim_${RUN_ID}` }),
  ).toHaveCount(0);
  await p.check("atributos: validaciones de definiciones", noop);
});

test("persona: el formulario generado carga valores válidos, rechaza inválidos por campo y guarda", async () => {
  await page.goto("/users");
  await act(page, async () => {
    await page.getByLabel("Correo electrónico", { exact: true }).fill(EMAIL);
    await page.getByLabel("Nombre", { exact: true }).fill("Walk Atributos");
    await page.getByLabel("Contraseña inicial (opcional)", { exact: true }).fill(PASSWORD);
    await page.getByRole("button", { name: "Crear usuario" }).click();
    await expect(await rowButton(page, `Gestionar ${EMAIL}`)).toBeVisible({
      timeout: 6000,
    });
  });
  await (await rowButton(page, `Gestionar ${EMAIL}`)).dispatchEvent("click");
  const section = page.getByRole("region", { name: `Atributos de ${EMAIL}` });
  await expect(section.getByLabel("Área walk es")).toBeVisible();
  await shot(page, "atributos-persona-formulario-generado");
  // inválidos: patrón (mayúsculas), rango (edad), largo
  await section.getByLabel("Área walk es").fill("VENTAS 1");
  await section.getByLabel("Edad walk es").fill("5");
  await section.getByLabel("Documento walk es").fill("x".repeat(40));
  await section.getByRole("button", { name: "Guardar atributos" }).click();
  await expect(page.getByRole("alert").first()).toBeVisible({ timeout: 8000 });
  await shot(page, "atributos-persona-errores-por-campo");
  // válidos
  await section.getByLabel("Área walk es").fill("ventas");
  await section.getByLabel("Nivel walk es").selectOption("senior");
  await section.getByLabel("Activo walk es").selectOption("true");
  await section.getByLabel("Edad walk es").fill("33");
  await section.getByLabel("País walk es").fill("Paraguay");
  await section.getByLabel("Documento walk es").fill("1234567");
  await act(page, async () => {
    await section.getByRole("button", { name: "Guardar atributos" }).click();
    await expect(page.getByRole("status").filter({ hasText: /Atributos guardados/ })).toBeVisible({
      timeout: 8000,
    });
  });
  await shot(page, "atributos-persona-guardados");
  // la lista de personas filtra por atributo declarado y el CSV agrega la columna (los pii salen ***)
  await p.check("atributos: persona", noop);
});

test("auditoría de datos: el diff del cambio de attributes (rojo/verde con contador) y el pii enmascarado", async () => {
  await page.goto("/data-audit");
  await page.getByLabel("Tabla", { exact: true }).fill("user");
  await page.getByRole("button", { name: "Filtrar", exact: true }).click();
  await settle(page, 800);
  const dialog = page.getByRole("dialog");
  const buttons = page.getByRole("button", { name: /^Ver diff / });
  const total = Math.min(await buttons.count(), 8);
  let found = false;
  for (let i = 0; i < total && !found; i += 1) {
    await buttons.nth(i).click();
    await expect(dialog).toBeVisible();
    const text = (await dialog.innerText()).toLowerCase();
    if (text.includes("attributes") && text.includes("***")) {
      found = true;
      await expect(dialog.getByRole("status")).toContainText(/columna/);
      await shot(page, "atributos-auditoria-diff-pii-enmascarado");
      expect(text).not.toContain("1234567");
    } else {
      await page.keyboard.press("Escape");
      await expect(dialog).toHaveCount(0);
    }
  }
  expect(found, "ningún diff reciente muestra attributes con el dato personal enmascarado").toBe(
    true,
  );
  await page.keyboard.press("Escape");
  await p.check("atributos: auditoría de datos", noop);
});

test("Mi cuenta: la persona ve y edita el atributo propio; el que edita la administración no aparece", async ({
  page: user,
}) => {
  const pr = probe(user);
  await pace("bff-login");
  await user.goto("/account");
  await user.waitForURL(/\/login\?interaction_id=/);
  await pace("login");
  await user.getByLabel("Correo electrónico").fill(EMAIL);
  await user.getByLabel("Contraseña").fill(PASSWORD);
  await user.getByRole("button", { name: "Ingresar", exact: true }).click();
  const me = user.getByRole("heading", { level: 1, name: "Mi cuenta" });
  for (let i = 0; i < 6 && !(await me.isVisible().catch(() => false)); i += 1) {
    const terms = user.getByLabel(/Acepto/);
    const later = user.getByRole("button", { name: "Más tarde" });
    if (await terms.isVisible().catch(() => false)) {
      await terms.check();
      await user.getByRole("button", { name: "Aceptar y continuar" }).click();
    } else if (await later.isVisible().catch(() => false)) await later.click();
    await user.waitForTimeout(600);
  }
  if (!(await me.isVisible().catch(() => false))) {
    await shot(user, "atributos-mi-cuenta-login-estado");
    console.log(`ESTADO ${user.url()}: ${(await user.locator("body").innerText()).slice(0, 400)}`);
  }
  await expect(me).toBeVisible();
  const box = user.locator("section", {
    has: user.getByRole("heading", { name: "Datos adicionales" }),
  });
  await expect(box.getByLabel("País walk es")).toHaveValue("Paraguay");
  await expect(user.getByLabel("Área walk es")).toHaveCount(0);
  await expect(user.getByLabel("Documento walk es")).toHaveCount(0);
  await shot(user, "atributos-mi-cuenta");
  await box.getByLabel("País walk es").fill("12345");
  await box.getByRole("button", { name: "Guardar datos" }).click();
  await expect(user.locator(".gd-field-error").first()).toBeVisible({ timeout: 8000 });
  await shot(user, "atributos-mi-cuenta-error");
  await box.getByLabel("País walk es").fill("Brasil");
  await box.getByRole("button", { name: "Guardar datos" }).click();
  await expect(user.getByRole("status").filter({ hasText: /Datos actualizados/ })).toBeVisible({
    timeout: 8000,
  });
  await shot(user, "atributos-mi-cuenta-guardado");
  for (const w of WIDTHS) {
    await user.setViewportSize({ width: w.width, height: w.height });
    await audit(user, "mi-cuenta-atributos", w);
  }
  await pr.check("atributos: mi cuenta", noop);
});

test("otra entidad: una definición de rol genera su formulario en Roles", async () => {
  await selectEntity("Roles");
  await createDef({ key: K.costo, label: "Centro de costo walk", type: "Texto", maxLength: "10" });
  await shot(page, "atributos-definicion-rol");
  await page.goto("/roles");
  await act(page, async () => {
    await page.getByLabel("Nombre del rol").fill(ROLE);
    await page.getByLabel("Descripción", { exact: true }).fill("Rol del recorrido de atributos");
    await page.getByLabel("Centro de costo walk es").fill("CC-100");
    await page.getByRole("button", { name: "Crear rol" }).click();
    await expect(await rowButton(page, `Permisos de ${ROLE}`)).toBeVisible({
      timeout: 6000,
    });
  });
  await (await rowButton(page, `Permisos de ${ROLE}`)).dispatchEvent("click");
  await expect(
    page
      .getByRole("region", { name: `Atributos de ${ROLE}` })
      .getByLabel("Centro de costo walk es"),
  ).toHaveValue("CC-100");
  await shot(page, "atributos-rol-formulario");
  await p.check("atributos: rol", noop);
});

test("borrar y restaurar una definición", async () => {
  await selectEntity("Personas (usuarios)");
  await act(page, async () => {
    await confirmDelete(page, `Eliminar el campo ${K.activo}`);
    await expect(page.getByRole("status").filter({ hasText: /Campo eliminado/ })).toBeVisible({
      timeout: 8000,
    });
  });
  await includeDeleted(page, true);
  await shot(page, "atributos-eliminado-visible");
  await act(page, async () => {
    await (await rowButton(page, `Restaurar el campo ${K.activo}`, true)).dispatchEvent("click");
    await expect(page.getByRole("status").filter({ hasText: /Campo restaurado/ })).toBeVisible({
      timeout: 8000,
    });
  });
  // con "Incluir eliminados" la lista trae también los borrados de corridas previas: se pagina hasta la fila
  await expect(await rowButton(page, `Eliminar el campo ${K.activo}`, true)).toBeVisible();
  await p.check("atributos: borrar y restaurar", noop);
});
