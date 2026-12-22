// Responsive: las pantallas principales de login-ui, Mi cuenta y admin-console en móvil (390x844),
// tablet (768x1024) y escritorio (1440x900), con captura y verificación de que el documento NO
// tiene scroll horizontal. En móvil también se informa de los controles táctiles menores a 44 px.
import { type Page } from "@playwright/test";
import { expect, test } from "./support/fixtures";
import { loginAdmin } from "./support/admin";
import { applyLocalBuild } from "./support/local-build";
import { finding, pace, settle, shot } from "./support/helpers";
import { ROUTES } from "./support/routes";

test.describe.configure({ mode: "serial" });

const WIDTHS = [
  { name: "movil", width: 390, height: 844 },
  { name: "tablet", width: 768, height: 1024 },
  { name: "escritorio", width: 1440, height: 900 },
] as const;

/** Ancho que sobra respecto del viewport (0 = sin scroll horizontal). */
async function overflowX(page: Page): Promise<{ extra: number; culprit: string }> {
  return page.evaluate(() => {
    const vw = document.documentElement.clientWidth;
    const extra = document.documentElement.scrollWidth - vw;
    let culprit = "";
    if (extra > 1) {
      for (const el of document.body.querySelectorAll("*")) {
        const r = el.getBoundingClientRect();
        if (r.width > 0 && r.right > vw + 1) {
          culprit = `${el.tagName.toLowerCase()}${el.className ? `.${String(el.className).split(" ")[0] ?? ""}` : ""}`;
          break;
        }
      }
    }
    return { extra: Math.max(0, extra), culprit };
  });
}

/** Controles visibles más chicos que 44x44 px (objetivo táctil mínimo en móvil). */
async function smallTargets(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const out: string[] = [];
    for (const el of document.querySelectorAll(
      "button, a[href], select, input:not([type=hidden])",
    )) {
      // Casillas y radios: el área táctil es la de su etiqueta.
      if (el.matches(".gd-infotip-button")) continue; // el área táctil se amplía con ::after (44 px)
      const box = el.matches("input[type=checkbox], input[type=radio]")
        ? (el.closest(".gd-check") ?? el.closest("label") ?? el)
        : el;
      const r = box.getBoundingClientRect();
      const cs = getComputedStyle(el);
      if (r.width === 0 || r.height === 0 || cs.visibility === "hidden") continue;
      if (el.matches("a.gd-skip-link")) continue;
      if (r.height < 44 || (r.width < 44 && !el.matches("a"))) {
        out.push(
          `${el.tagName.toLowerCase()} «${(el.getAttribute("aria-label") ?? el.textContent ?? "").trim().slice(0, 30)}» ${String(Math.round(r.width))}x${String(Math.round(r.height))}`,
        );
      }
    }
    return out;
  });
}

async function audit(page: Page, screen: string, w: (typeof WIDTHS)[number]): Promise<void> {
  await settle(page, 500);
  await shot(page, `resp-${w.name}-${screen}`);
  const o = await overflowX(page);
  expect
    .soft(o.extra, `scroll horizontal en ${screen} @${String(w.width)} (${o.culprit})`)
    .toBeLessThanOrEqual(1);
  if (o.extra > 1) {
    finding(`${screen} @${String(w.width)}`, "overflow-x", `+${String(o.extra)}px (${o.culprit})`);
    console.log(
      `HALLAZGO overflow-x ${screen} @${String(w.width)}: +${String(o.extra)}px ${o.culprit}`,
    );
  }
  if (w.name === "movil") {
    const small = await smallTargets(page);
    if (small.length > 0) {
      finding(
        `${screen} @${String(w.width)}`,
        "tactil",
        `${String(small.length)} controles < 44px, ej.: ${small.slice(0, 3).join("; ")}`,
      );
    }
  }
}

for (const w of WIDTHS) {
  test(`login-ui ${w.name}`, async ({ browser }) => {
    const ctx = await browser.newContext({
      locale: "es-AR",
      viewport: { width: w.width, height: w.height },
    });
    await applyLocalBuild(ctx);
    const page = await ctx.newPage();
    await pace("bff-login");
    await page.goto("/");
    await page.waitForURL(/\/login\?interaction_id=/);
    await audit(page, "login", w);
    // Navegación directa (con la interacción actual): con una build local de login-ui contra un
    // servidor sin `registrationEnabled` el enlace "Crear una cuenta" no se ofrece.
    const id = new URL(page.url()).searchParams.get("interaction_id") ?? "";
    await page.goto(`/register?interaction_id=${id}&tenant=demo&lang=es`);
    await expect(page.getByRole("heading", { name: "Crear una cuenta" })).toBeVisible();
    await audit(page, "registro", w);
    await page.goto(`/reset?interaction_id=${id}&tenant=demo&lang=es`);
    await expect(page.getByRole("heading", { name: "Recuperar contraseña" })).toBeVisible();
    await audit(page, "recuperar", w);
    await page.goto("/device");
    await audit(page, "device", w);
    await ctx.close();
  });
}

test("Mi cuenta y admin-console en los 3 anchos", async ({ browser }) => {
  const { context, page } = await loginAdmin(browser);
  for (const w of WIDTHS) {
    await page.setViewportSize({ width: w.width, height: w.height });
    await page.goto("/account");
    await expect(page.getByRole("heading", { level: 1, name: "Mi cuenta" })).toBeVisible();
    await audit(page, "mi-cuenta", w);
    for (const r of ROUTES) {
      await page.goto(r.path);
      await expect(
        page.getByRole("heading", { level: 1, name: r.heading, exact: true }),
      ).toBeVisible();
      await audit(page, `admin-${r.name}`, w);
    }
  }
  await context.close();
});
