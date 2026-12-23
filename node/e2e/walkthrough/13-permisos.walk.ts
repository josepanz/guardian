// Pasada de PERMISOS: carla.ruiz (rol de consulta, sin permisos de administración) y gabriela.rios
// (sin ningún rol) entran a la consola: no ven secciones ni datos, no pueden ejecutar acciones (la
// API responde 401/403/404) y no ven nada del tenant `acme` (anti-BOLA).
import { type Page } from "@playwright/test";
import { expect, test } from "./support/fixtures";
import { apiCall, myTenantId } from "./support/api";
import { BASE, DEMO_PASSWORD, pace, probe, settle, shot, tenantPublicId } from "./support/helpers";
import { ROUTES } from "./support/routes";

const USERS = [
  { email: "carla.ruiz@example.com", tag: "carla-consulta" },
  { email: "gabriela.rios@example.com", tag: "gabriela-sin-rol" },
] as const;

async function signIn(page: Page, email: string): Promise<void> {
  await pace("bff-login");
  await page.goto("/");
  await page.waitForURL(/\/login\?interaction_id=/);
  await pace("login");
  await page.getByLabel("Correo electrónico").fill(email);
  await page.getByLabel("Contraseña").fill(DEMO_PASSWORD());
  await page.getByRole("button", { name: "Ingresar", exact: true }).click();
  const home = page.getByRole("heading", { level: 1, name: "Inicio" });
  for (let i = 0; i < 6 && !(await home.isVisible().catch(() => false)); i++) {
    const terms = page.getByLabel(/Acepto/);
    const later = page.getByRole("button", { name: "Más tarde" });
    if (await terms.isVisible().catch(() => false)) {
      await terms.check();
      await page.getByRole("button", { name: "Aceptar y continuar" }).click();
    } else if (await later.isVisible().catch(() => false)) {
      await later.click();
    }
    await page.waitForTimeout(600);
  }
}

for (const u of USERS) {
  test(`${u.tag}: la consola no muestra secciones ni datos y la API deniega las acciones`, async ({
    browser,
  }) => {
    const ctx = await browser.newContext({ locale: "es-AR" });
    const page = await ctx.newPage();
    const p = probe(page);
    await signIn(page, u.email);
    await settle(page);
    await shot(page, `permisos-${u.tag}-inicio`);
    // 1) Menú: ninguna sección de administración.
    const links = await page
      .getByRole("navigation", { name: "Secciones" })
      .getByRole("link")
      .allTextContents();
    console.log(`MENÚ de ${u.email}: ${links.join(" | ") || "(vacío)"}`);
    const admin = ROUTES.filter((r) => r.path !== "/").map((r) => r.heading);
    expect(
      links.filter((l) => admin.includes(l)),
      "secciones visibles sin permiso",
    ).toEqual([]);
    // 2) Entrar a mano por URL: sin datos (aviso de permiso o pantalla vacía), sin filas de tablas.
    for (const r of ROUTES.filter((x) => x.path !== "/")) {
      await page.goto(r.path);
      await settle(page, 250);
      const rows = await page.getByRole("row").count();
      const forbidden = await page.getByText(/No tenés permiso/).count();
      expect(rows > 1 && forbidden === 0, `${u.email} ve una tabla con datos en ${r.path}`).toBe(
        false,
      );
    }
    await shot(page, `permisos-${u.tag}-url-directa`);
    // 3) API con su sesión: lecturas y acciones denegadas; nada de acme.
    const demo = await myTenantId(page);
    const acme = tenantPublicId("acme");
    const reads = [
      "/v1/admin/tenants",
      `/v1/admin/tenants/${demo}/users`,
      `/v1/admin/tenants/${demo}/roles`,
      `/v1/admin/tenants/${demo}/clients`,
      `/v1/admin/tenants/${demo}/webhooks`,
      `/v1/admin/tenants/${demo}/audit`,
      `/v1/admin/tenants/${demo}/legal-documents`,
      `/v1/admin/tenants/${acme}`,
      `/v1/admin/tenants/${acme}/users`,
      `/v1/admin/tenants/${acme}/roles`,
    ];
    for (const path of reads) {
      const res = await apiCall(page, "GET", path);
      expect([401, 403, 404], `${u.email} GET ${path} → ${String(res.status)}`).toContain(
        res.status,
      );
    }
    const writes: ["POST" | "PATCH" | "DELETE", string, unknown][] = [
      ["POST", `/v1/admin/tenants/${demo}/users`, { email: "intruso@example.com" }],
      ["POST", `/v1/admin/tenants/${demo}/roles`, { name: "intruso", permissions: [] }],
      ["PATCH", `/v1/admin/tenants/${demo}`, { name: "Hackeado" }],
      ["DELETE", `/v1/admin/tenants/${demo}`, undefined],
      ["POST", "/v1/admin/tenants", { slug: "intruso", name: "x" }],
      ["POST", `/v1/admin/tenants/${acme}/users`, { email: "intruso@example.com" }],
      ["PATCH", `/v1/admin/tenants/${acme}`, { name: "Hackeado" }],
    ];
    for (const [method, path, body] of writes) {
      const res = await apiCall(page, method, path, body);
      expect([401, 403, 404], `${u.email} ${method} ${path} → ${String(res.status)}`).toContain(
        res.status,
      );
    }
    await p.check(`permisos ${u.tag}`, { allowHttp: [/^4\d\d /] });
    await ctx.close();
  });
}

test("sin sesión: la API de administración responde 401", async ({ request }) => {
  for (const path of ["/v1/admin/tenants", "/v1/admin/tenants/x/users", "/v1/admin/signing-keys"]) {
    const res = await request.get(path, { headers: { origin: BASE } });
    expect(res.status(), path).toBe(401);
  }
  const post = await request.post("/v1/admin/tenants", {
    data: { slug: "x", name: "x" },
    headers: { origin: BASE },
  });
  expect([401, 403]).toContain(post.status());
});
