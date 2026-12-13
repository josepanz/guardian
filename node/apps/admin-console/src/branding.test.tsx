// Branding en la consola: plataforma aplicada a la propia UI (tokens, oscuro, favicon, overrides por
// pantalla, data-gd-screen) y el editor con vista previa en vivo.
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ADMIN_SCREEN_IDS, LOGIN_UI_SCREEN_IDS, SCREEN_CATALOG_VERSION } from "./branding/catalog";
import {
  DEFAULT_LIGHT,
  contrastWarnings,
  docToDraft,
  draftToDoc,
  EMPTY_DRAFT,
} from "./branding/draft";
import { ROUTES } from "./router";
import { mount, page, type Call, type Reply } from "./test/harness";

const T = "/v1/admin/tenants/t-demo";

const pal = (primary: string, bg: string, text: string) => ({
  primary,
  accent: "#0f766e",
  bg,
  surface: bg,
  text,
  muted: "#555555",
  danger: "#b91c1c",
});

const PLATFORM = {
  colorScheme: "auto",
  palette: {
    light: pal("#112233", "#ffffff", "#111111"),
    dark: pal("#99aaff", "#101010", "#f0f0f0"),
  },
  radius: 10,
  spacing: 1.1,
  shadow: "sm",
  buttonStyle: "outline",
  logoPosition: "left",
  fontFamily: "Inter, sans-serif",
  faviconUrl: "https://cdn.example.com/f.ico",
  screens: { "admin-tenants": { radius: 0 } },
};

function stubDark(dark: boolean): void {
  vi.stubGlobal(
    "matchMedia",
    (query: string): MediaQueryList =>
      ({
        matches: dark && query.includes("dark"),
        media: query,
        addEventListener: () => undefined,
        removeEventListener: () => undefined,
      }) as unknown as MediaQueryList,
  );
}

afterEach(() => {
  vi.unstubAllGlobals();
  document.head.innerHTML = "";
  document.documentElement.removeAttribute("data-gd-scheme");
});

describe("branding de plataforma aplicado a la consola", () => {
  const handler = (c: Call): Reply | undefined =>
    c.path === "/v1/platform/branding" ? { status: 200, body: PLATFORM } : page([]);

  it("aplica tokens, favicon y marca la raíz con data-gd-screen", async () => {
    stubDark(false);
    mount("/tenants", handler);
    const heading = await screen.findByRole("heading", { level: 1, name: "Tenants" });
    const shell = heading.closest("[data-gd-screen]");
    expect(shell).toHaveAttribute("data-gd-screen", "admin-tenants");
    expect(shell).toHaveClass("gd-shell");
    const root = document.documentElement;
    await waitFor(() => {
      expect(root.style.getPropertyValue("--gd-primary")).toBe("#112233");
    });
    expect(root.style.getPropertyValue("--gd-radius")).toBe("10px");
    expect(root.dataset.gdScheme).toBe("light");
    expect(document.head.querySelector("link[rel=icon]")).toHaveAttribute(
      "href",
      "https://cdn.example.com/f.ico",
    );
    // El override de la pantalla solo vive en su raíz.
    await waitFor(() => {
      expect((shell as HTMLElement).style.getPropertyValue("--gd-radius")).toBe("0px");
    });
  });

  it("modo oscuro automático", async () => {
    stubDark(true);
    mount("/tenants", handler);
    await screen.findByRole("heading", { level: 1, name: "Tenants" });
    await waitFor(() => {
      expect(document.documentElement.dataset.gdScheme).toBe("dark");
    });
    expect(document.documentElement.style.getPropertyValue("--gd-primary")).toBe("#99aaff");
  });

  it("cada ruta usa su screenId admin-*", async () => {
    mount("/data-audit", (c) =>
      c.path.startsWith(`${T}/data-audit`)
        ? { status: 200, body: { items: [], nextBefore: null } }
        : page([]),
    );
    const heading = await screen.findByRole("heading", { level: 1, name: "Auditoría de datos" });
    expect(heading.closest("[data-gd-screen]")).toHaveAttribute(
      "data-gd-screen",
      "admin-data-audit",
    );
  });

  it("sin branding (404) se queda con el tema por defecto", async () => {
    mount("/tenants", (c) => (c.path === "/v1/platform/branding" ? { status: 404 } : page([])));
    await screen.findByRole("heading", { level: 1, name: "Tenants" });
    expect(document.documentElement.style.getPropertyValue("--gd-primary")).toBe("");
  });
});

describe("catálogo de pantallas", () => {
  const server = readFileSync(
    resolve(import.meta.dirname, "../../auth-server/src/modules/tenants/branding-schema.ts"),
    "utf8",
  );
  const listOf = (name: string): string[] => {
    const body =
      new RegExp(`export const ${name} = \\[([\\s\\S]*?)\\] as const`).exec(server)?.[1] ?? "";
    return [...body.matchAll(/"([a-z-]+)"/g)].map((m) => m[1] ?? "");
  };

  it("coincide con SCREEN_IDS del servidor (versión 3)", () => {
    expect(SCREEN_CATALOG_VERSION).toBe(Number(/SCREEN_CATALOG_VERSION = (\d+)/.exec(server)?.[1]));
    expect([...ADMIN_SCREEN_IDS].sort()).toEqual(listOf("ADMIN_CONSOLE_SCREENS").sort());
    expect([...LOGIN_UI_SCREEN_IDS]).toEqual(listOf("LOGIN_UI_SCREENS"));
    expect(new Set(ROUTES.map((r) => r.screenId)).size).toBe(ROUTES.length);
  });
});

describe("editor de branding", () => {
  const tenantDoc = {
    colorScheme: "light",
    radius: 8,
    palette: { light: pal("#112233", "#ffffff", "#111111") },
    notificationTexts: { es: { emailFooter: "Pie <b>" } },
  };

  const handler = (c: Call): Reply | undefined => {
    if (c.path === `${T}/branding`)
      return c.method === "PUT" ? { status: 200, body: c.body } : { status: 200, body: tenantDoc };
    if (c.path === "/v1/platform/branding") return { status: 200, body: PLATFORM };
    if (c.path === "/v1/admin/platform/branding") {
      return { status: 200, body: c.method === "PUT" ? c.body : PLATFORM };
    }
    return page([]);
  };

  it("carga el documento y la vista previa aplica el borrador en vivo", async () => {
    const user = userEvent.setup();
    mount("/branding", handler);
    const radius = await screen.findByLabelText("Radio de borde (0 a 24 px)");
    expect(radius).toHaveValue(8);
    const preview = screen.getByLabelText("Vista previa", { selector: ".gd-preview" });
    await waitFor(() => {
      expect(preview.style.getPropertyValue("--gd-radius")).toBe("8px");
    });
    await user.clear(radius);
    await user.type(radius, "20");
    await waitFor(() => {
      expect(preview.style.getPropertyValue("--gd-radius")).toBe("20px");
    });
    expect(preview).toHaveAttribute("data-gd-screen", "preview");
    expect(preview.getAttribute("style")).not.toMatch(/url\(/);
  });

  it("guarda el documento completo (solo lo completado) con PUT", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/branding", handler);
    await screen.findByLabelText("Radio de borde (0 a 24 px)");
    await user.type(screen.getByLabelText("Familia de fuente"), "Inter, sans-serif");
    await user.selectOptions(screen.getByLabelText("Sombra"), "md");
    await user.click(screen.getByRole("button", { name: "Guardar branding" }));
    expect(await screen.findByText("Branding guardado.")).toBeInTheDocument();
    const put = calls.find((c) => c.method === "PUT");
    expect(put?.path).toBe(`${T}/branding`);
    expect(put?.body).toMatchObject({
      colorScheme: "light",
      radius: 8,
      fontFamily: "Inter, sans-serif",
      shadow: "md",
      notificationTexts: { es: { emailFooter: "Pie <b>" } },
    });
    expect(put?.body).not.toHaveProperty("logoUrl");
  });

  it("muestra las razones 422 del servidor (contraste, fuente fuera de la allowlist)", async () => {
    const user = userEvent.setup();
    mount("/branding", (c) =>
      c.method === "PUT"
        ? {
            status: 422,
            body: {
              code: "BRANDING_INVALID",
              reasons: ["CONTRAST:text-on-bg:palette.light", "FONT_ORIGIN_NOT_ALLOWED"],
            },
          }
        : handler(c),
    );
    await screen.findByLabelText("Radio de borde (0 a 24 px)");
    await user.click(screen.getByRole("button", { name: "Guardar branding" }));
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("CONTRAST:text-on-bg:palette.light");
    expect(alert).toHaveTextContent("FONT_ORIGIN_NOT_ALLOWED");
  });

  it("override por pantalla: se edita y viaja en screens.<screenId>", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/branding", handler);
    await screen.findByLabelText("Radio de borde (0 a 24 px)");
    await user.selectOptions(screen.getByLabelText("Pantalla a personalizar"), "login");
    await user.type(await screen.findByLabelText("Radio de borde (0 a 24 px) de login"), "0");
    await user.click(screen.getByRole("button", { name: "Guardar branding" }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === "PUT")?.body).toMatchObject({
        screens: { login: { radius: 0 } },
      });
    });
  });

  it("avisa el contraste insuficiente de la paleta antes de guardar", async () => {
    const user = userEvent.setup();
    mount("/branding", (c) =>
      c.path === `${T}/branding` && c.method === "GET" ? { status: 200, body: {} } : handler(c),
    );
    await screen.findByLabelText("Radio de borde (0 a 24 px)");
    await user.click(screen.getByLabelText("Definir paleta clara"));
    const text = screen.getByLabelText("Texto (paleta clara)");
    // type=color: no hay teclado, se fija el valor por evento.
    fireEvent.change(text, { target: { value: "#eeeeee" } });
    expect(await screen.findByText(/Contraste insuficiente/)).toBeInTheDocument();
  });

  it("la plataforma se edita aparte y recarga el branding de la consola al guardar", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/branding", handler);
    await screen.findByLabelText("Radio de borde (0 a 24 px)");
    await user.selectOptions(screen.getByLabelText("Branding de"), "platform");
    await waitFor(() => {
      expect(screen.getByLabelText("Radio de borde (0 a 24 px)")).toHaveValue(10);
    });
    expect(screen.queryByText(/Textos de notificación/)).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Guardar branding" }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === "PUT")?.path).toBe("/v1/admin/platform/branding");
    });
    await waitFor(() => {
      expect(calls.filter((c) => c.path === "/v1/platform/branding").length).toBeGreaterThan(1);
    });
  });

  it("sin permiso de escritura no ofrece guardar", async () => {
    mount("/branding", handler, { permissions: ["branding:read"] });
    await screen.findByLabelText("Radio de borde (0 a 24 px)");
    expect(screen.queryByRole("button", { name: "Guardar branding" })).not.toBeInTheDocument();
    expect(screen.queryByLabelText("Branding de")).not.toBeInTheDocument();
    const section = screen.getByRole("region", { name: "Tokens globales" });
    expect(within(section).getByLabelText("Esquema de color")).toBeInTheDocument();
  });
});

describe("borrador de branding", () => {
  it("ida y vuelta: solo lo completado viaja", () => {
    const doc = {
      radius: 12,
      shadow: "sm",
      palette: { light: DEFAULT_LIGHT },
      screens: { login: { radius: 0 }, email: {} },
      texts: { es: { loginTitle: "Hola", footer: "   " } },
    };
    const draft = docToDraft(doc);
    expect(draft.radius).toBe("12");
    expect(draftToDoc(draft)).toEqual({
      radius: 12,
      shadow: "sm",
      palette: { light: DEFAULT_LIGHT },
      screens: { login: { radius: 0 } },
      texts: { es: { loginTitle: "Hola" } },
    });
    expect(draftToDoc(EMPTY_DRAFT)).toEqual({});
    expect(docToDraft(null)).toEqual(EMPTY_DRAFT);
  });

  it("avisa contraste insuficiente y valida hex", () => {
    expect(contrastWarnings(DEFAULT_LIGHT)).toEqual([]);
    expect(contrastWarnings({ ...DEFAULT_LIGHT, text: "#dddddd" }).length).toBeGreaterThan(0);
    expect(contrastWarnings({ ...DEFAULT_LIGHT, text: "no" })).toEqual([]);
    expect(contrastWarnings(undefined)).toEqual([]);
  });
});
