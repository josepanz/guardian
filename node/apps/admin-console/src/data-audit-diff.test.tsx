// Diff de la auditoría de datos al estilo GitHub/GitLab: Antes en rojo suave, Después en verde suave,
// resumen con plural, filas añadidas/quitadas/null/vacías distinguidas sin depender del color, y
// contraste AA de los colores del tema claro y oscuro.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { I18nProvider } from "./i18n/I18nProvider";
import { DiffView, diffRows, summaryOf } from "./pages/DataAuditDiff";
import { mount } from "./test/harness";

const T = "/v1/admin/tenants/t-demo";
const base = {
  seq: 11,
  at: "2026-01-01T00:00:00Z",
  table: "role",
  recordId: "role-1",
  operation: "update",
  actor: "user:u1",
  reason: "ajuste",
  traceId: null,
  ip: null,
  userAgent: null,
  changedColumns: [] as string[],
  oldData: null as Record<string, unknown> | null,
  newData: null as Record<string, unknown> | null,
};
type Entry = Parameters<typeof diffRows>[0];
const entry = (over: Partial<typeof base>): Entry & typeof base => ({ ...base, ...over });

describe("diffRows", () => {
  it("clasifica cada columna: cambiada, añadida (no estaba) o quitada (ya no está)", () => {
    const rows = diffRows(
      entry({
        changedColumns: ["description", "nuevo", "viejo"],
        oldData: { description: "a", viejo: "x" },
        newData: { description: "b", nuevo: "y" },
      }),
    );
    expect(rows.map((r) => [r.column, r.kind])).toEqual([
      ["description", "changed"],
      ["nuevo", "added"],
      ["viejo", "removed"],
    ]);
    expect(rows[1]).toMatchObject({ beforeState: "absent", after: "y" });
    expect(rows[2]).toMatchObject({ afterState: "absent", before: "x" });
  });

  it("distingue null, cadena vacía y columna ausente", () => {
    const rows = diffRows(
      entry({
        changedColumns: ["a", "b", "c"],
        oldData: { a: null, b: "", c: 0 },
        newData: { a: "", b: null, c: false },
      }),
    );
    expect(rows.map((r) => [r.beforeState, r.afterState])).toEqual([
      ["null", "empty"],
      ["empty", "null"],
      ["text", "text"],
    ]);
    expect(rows[2]).toMatchObject({ before: "0", after: "false" });
  });

  it("insert: todo añadido; delete: todo quitado; el resumen cuenta según la operación", () => {
    const ins = diffRows(entry({ operation: "insert", newData: { a: "1", b: "2" } }));
    expect(ins.every((r) => r.kind === "added")).toBe(true);
    expect(summaryOf(ins, "insert")).toEqual({ kind: "added", count: 2 });
    const del = diffRows(entry({ operation: "delete", oldData: { a: "1" } }));
    expect(del.every((r) => r.kind === "removed")).toBe(true);
    expect(summaryOf(del, "delete")).toEqual({ kind: "removed", count: 1 });
    expect(summaryOf(ins, "update")).toEqual({ kind: "changed", count: 2 });
  });
});

function view(e: Entry & typeof base, search = ""): void {
  render(
    <I18nProvider search={search}>
      <DiffView entry={e as never} />
    </I18nProvider>,
  );
}

describe("DiffView", () => {
  const e = entry({
    changedColumns: ["description", "nota", "viejo", "largo"],
    oldData: { description: "vieja", nota: null, viejo: "x", largo: "L".repeat(400) },
    newData: { description: "nueva", nota: "", nuevo: 1, largo: "M".repeat(400) },
  });

  it("resumen con plural y columnas Antes (rojo) / Después (verde) con prefijo −/+ y etiqueta de fila", () => {
    view(e);
    expect(screen.getByRole("status")).toHaveTextContent("4 columnas cambiadas");
    const table = screen.getByRole("table", { name: "Antes y después" });
    const row = within(table).getByRole("row", { name: /description/ });
    const cells = within(row).getAllByRole("cell");
    expect(cells[0]).toHaveClass("gd-diff__cell", "gd-diff__cell--before");
    expect(cells[1]).toHaveClass("gd-diff__cell", "gd-diff__cell--after");
    expect(cells[0]).toHaveTextContent("−vieja");
    expect(cells[1]).toHaveTextContent("+nueva");
    expect(within(row).getByText("cambiada")).toBeInTheDocument();
    // columna quitada: el lado "después" queda vacío y accesible
    const removed = within(table).getByRole("row", { name: /viejo/ });
    expect(within(removed).getByText("quitada")).toBeInTheDocument();
    expect(within(removed).getAllByRole("cell")[1]).toHaveClass("gd-diff__cell--none");
    expect(within(removed).getByText(/sin valor/)).toBeInTheDocument();
  });

  it("null y cadena vacía se muestran distintos; los valores largos se acotan y ajustan por CSS", () => {
    view(e);
    const nota = screen.getByRole("row", { name: /nota/ });
    const cells = within(nota).getAllByRole("cell");
    expect(within(need(cells[0])).getByText("null")).toHaveClass("gd-diff__value--null");
    expect(within(need(cells[1])).getByText("(cadena vacía)")).toHaveClass("gd-diff__value--empty");
    const largo = screen.getByRole("row", { name: /largo/ });
    expect(within(largo).getAllByRole("cell")[0]?.querySelector(".gd-diff__value")).not.toBeNull();
  });

  it("singular", () => {
    view(entry({ changedColumns: ["a"], oldData: { a: "1" }, newData: { a: "2" } }));
    expect(screen.getByRole("status")).toHaveTextContent("1 columna cambiada");
  });

  it("en inglés y portugués", () => {
    view(e, "?lang=en");
    expect(screen.getByRole("status")).toHaveTextContent("4 columns changed");
    expect(screen.getAllByText("changed").length).toBeGreaterThan(0);
  });

  it("en portugués", () => {
    view(e, "?lang=pt");
    expect(screen.getByRole("status")).toHaveTextContent("4 colunas alteradas");
  });

  it("los valores del servidor se muestran como texto (nunca HTML)", () => {
    view(
      entry({
        changedColumns: ["n"],
        oldData: { n: "<img src=x onerror=alert(1)>" },
        newData: { n: "<b>x</b>" },
      }),
    );
    expect(document.querySelector("img")).toBeNull();
    expect(document.querySelector("b")).toBeNull();
    expect(screen.getByText("<b>x</b>")).toBeInTheDocument();
  });
});

describe("diff en el diálogo de la auditoría de datos", () => {
  it("el modal muestra el resumen y el diff coloreado", async () => {
    const user = userEvent.setup();
    mount("/data-audit", (c) =>
      c.path.startsWith(`${T}/data-audit`)
        ? {
            status: 200,
            body: {
              items: [
                {
                  ...base,
                  changedColumns: ["description"],
                  oldData: { description: "vieja" },
                  newData: { description: "nueva" },
                },
              ],
              nextBefore: null,
            },
          }
        : undefined,
    );
    await user.click(await screen.findByRole("button", { name: "Ver diff 11" }));
    const dialog = await screen.findByRole("dialog", { name: /Diff del cambio 11/ });
    expect(within(dialog).getByText("1 columna cambiada")).toBeInTheDocument();
    expect(dialog.querySelector(".gd-diff__cell--before")).not.toBeNull();
    expect(dialog.querySelector(".gd-diff__cell--after")).not.toBeNull();
  });
});

// ---------------------------------------------------------------- contraste AA de los colores del diff

function need<T>(v: T | undefined): T {
  if (v === undefined) throw new Error("falta el elemento");
  return v;
}

const css = readFileSync(resolve(process.cwd(), "src/styles.css"), "utf8");

/** Variables `--gd-*` declaradas dentro del bloque que empieza en `selector {`. */
function vars(selector: string): Record<string, string> {
  const start = css.indexOf(`${selector} {`);
  if (start < 0) throw new Error(`falta ${selector}`);
  const body = css.slice(start, css.indexOf("}", start));
  const out: Record<string, string> = {};
  for (const m of body.matchAll(/(--gd-[\w-]+):\s*(#[0-9a-f]{6})/gi)) {
    out[String(m[1])] = String(m[2]);
  }
  return out;
}

function luminance(hex: string): number {
  const ch = [1, 3, 5].map((i) => {
    const v = parseInt(hex.slice(i, i + 2), 16) / 255;
    return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * (ch[0] ?? 0) + 0.7152 * (ch[1] ?? 0) + 0.0722 * (ch[2] ?? 0);
}
const contrast = (a: string, b: string): number => {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return ((hi ?? 0) + 0.05) / ((lo ?? 0) + 0.05);
};

describe("contraste AA de los colores del diff", () => {
  const light = vars(":root");
  const dark = vars(':root[data-gd-scheme="dark"]');
  const auto = vars(":root:not([data-gd-scheme])");
  const themes: [string, Record<string, string>, Record<string, string>][] = [
    ["claro", light, light],
    ["oscuro (data-gd-scheme)", { ...light, ...dark }, dark],
    ["oscuro (prefers-color-scheme)", { ...light, ...auto }, auto],
  ];
  it.each(themes)("tema %s: texto y prefijo sobre rojo/verde ≥ 4,5:1", (_name, all) => {
    for (const bg of ["--gd-diff-del-bg", "--gd-diff-add-bg"] as const) {
      const fill = all[bg] ?? "";
      expect(fill, bg).toMatch(/^#/);
      expect(contrast(all["--gd-text"] ?? "", fill), `${bg} texto`).toBeGreaterThanOrEqual(4.5);
    }
    expect(
      contrast(all["--gd-diff-del-mark"] ?? "", all["--gd-diff-del-bg"] ?? ""),
    ).toBeGreaterThanOrEqual(4.5);
    expect(
      contrast(all["--gd-diff-add-mark"] ?? "", all["--gd-diff-add-bg"] ?? ""),
    ).toBeGreaterThanOrEqual(4.5);
  });
});
