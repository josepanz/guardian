// Chequeos responsive compartidos: sin scroll horizontal y (en móvil) objetivos táctiles de 44 px.
import { expect, type Page } from "@playwright/test";
import { finding, settle, shot } from "./helpers";

export const WIDTHS = [
  { name: "movil", width: 390, height: 844 },
  { name: "tablet", width: 768, height: 1024 },
  { name: "escritorio", width: 1440, height: 900 },
] as const;

/** Ancho que sobra respecto del viewport (0 = sin scroll horizontal). */
export async function overflowX(page: Page): Promise<{ extra: number; culprit: string }> {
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
export async function smallTargets(page: Page): Promise<string[]> {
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

export async function audit(page: Page, screen: string, w: (typeof WIDTHS)[number]): Promise<void> {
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
