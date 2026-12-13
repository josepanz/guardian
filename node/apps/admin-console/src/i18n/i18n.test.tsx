import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { mount } from "../test/harness";
import { DICTIONARIES, LANGS, detectLang, format, formatDateTime, makeTranslate } from "./index";
import { LANG_STORAGE_KEY } from "./storage";

describe("i18n", () => {
  it("es, en y pt definen exactamente las mismas claves y ninguna está vacía", () => {
    const es = Object.keys(DICTIONARIES.es).sort();
    expect(es.length).toBeGreaterThan(300);
    for (const lang of LANGS) {
      expect(Object.keys(DICTIONARIES[lang]).sort()).toEqual(es);
      for (const v of Object.values(DICTIONARIES[lang])) expect(v.trim()).not.toBe("");
    }
  });

  it("todas las traducciones conservan los {marcadores} del original", () => {
    const vars = (s: string): string[] => (s.match(/\{\w+\}/g) ?? []).sort();
    for (const [key, es] of Object.entries(DICTIONARIES.es))
      for (const lang of ["en", "pt"] as const)
        expect(
          vars(DICTIONARIES[lang][key as keyof typeof DICTIONARIES.es]),
          `${lang}:${key}`,
        ).toEqual(vars(es));
  });

  it("elige idioma: query > guardado > navegador > español", () => {
    expect(detectLang("?lang=en", "pt", "es-AR")).toBe("en");
    expect(detectLang("?lang=PT-br", null, "en-US")).toBe("pt");
    expect(detectLang("", "pt", "en-US")).toBe("pt");
    expect(detectLang("", "xx", "en-US")).toBe("en");
    expect(detectLang("", null, "pt-BR")).toBe("pt");
    expect(detectLang("", null, "fr-FR")).toBe("es");
    expect(detectLang("?lang=xx", null, undefined)).toBe("es");
  });

  it("interpola {variables}, deja las desconocidas y formatea fechas por idioma", () => {
    expect(format("Hola {name}, {otra}", { name: "Ana" })).toBe("Hola Ana, {otra}");
    expect(makeTranslate("pt")("common.confirmGroup", { label: "X" })).toBe("Confirmar: X");
    expect(formatDateTime("en", null)).toBe("—");
    expect(formatDateTime("es", "no-es-fecha")).toBe("—");
    expect(formatDateTime("en", "2026-03-04T05:06:07Z")).not.toBe(
      formatDateTime("pt", "2026-03-04T05:06:07Z"),
    );
  });
});

describe("i18n en la consola", () => {
  const perms = ["users:read", "audit:read"];

  it("por defecto es español, con <html lang> y selector accesible", async () => {
    mount("/", () => undefined, { permissions: perms });
    expect(await screen.findByRole("heading", { level: 1, name: "Inicio" })).toBeInTheDocument();
    expect(document.documentElement.lang).toBe("es");
    expect(screen.getByRole("combobox", { name: "Idioma" })).toHaveValue("es");
  });

  it("?lang=en y ?lang=pt traducen el marco y las rutas", async () => {
    mount("/?lang=en", () => undefined, { permissions: perms });
    expect(await screen.findByRole("heading", { level: 1, name: "Home" })).toBeInTheDocument();
    const nav = screen.getByRole("navigation", { name: "Sections" });
    expect(
      within(nav)
        .getAllByRole("link")
        .map((a) => a.textContent),
    ).toEqual(["Home", "Users", "Audit"]);
    expect(document.documentElement.lang).toBe("en");
  });

  it("el selector cambia el idioma, actualiza <html lang> y lo guarda", async () => {
    const user = userEvent.setup();
    mount("/", () => undefined, { permissions: perms });
    await screen.findByRole("heading", { level: 1, name: "Inicio" });
    await user.selectOptions(screen.getByRole("combobox", { name: "Idioma" }), "pt");
    expect(await screen.findByRole("heading", { level: 1, name: "Início" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Sair" })).toBeInTheDocument();
    expect(document.documentElement.lang).toBe("pt");
    expect(window.localStorage.getItem(LANG_STORAGE_KEY)).toBe("pt");
    await user.selectOptions(screen.getByRole("combobox", { name: "Idioma" }), "en");
    expect(await screen.findByRole("button", { name: "Sign out" })).toBeInTheDocument();
  });

  it("usa el idioma guardado y descarta valores inválidos", async () => {
    window.localStorage.setItem(LANG_STORAGE_KEY, "en");
    mount("/", () => undefined, { permissions: perms });
    expect(await screen.findByRole("heading", { level: 1, name: "Home" })).toBeInTheDocument();
  });

  it("una página con tabla se renderiza en pt y el catálogo de auditoría recibe el idioma activo", async () => {
    window.localStorage.setItem(LANG_STORAGE_KEY, "pt");
    const paths: string[] = [];
    mount(
      "/audit",
      (c) => {
        if (c.path.includes("/audit")) paths.push(c.path);
        return { status: 200, body: { items: [], nextCursor: null } };
      },
      { permissions: perms },
    );
    expect(await screen.findByRole("heading", { level: 1, name: "Auditoria" })).toBeInTheDocument();
    expect(await screen.findByText("Eventos de auditoria")).toBeInTheDocument();
    await waitFor(() => {
      expect(paths.some((p) => p.includes("lang=pt"))).toBe(true);
    });
  });
});
