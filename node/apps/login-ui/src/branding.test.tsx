// Branding completo en las pantallas: tokens, modo oscuro, favicon, overrides por pantalla,
// `data-gd-screen` en la raíz y clases `gd-*` estables (contrato público de docs/THEMING.md).
import { render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";
import { GuardianApi } from "./api/client";
import { fakeFetch, VIEW, type Handler } from "./test/fakeServer";

const ID = "interaction-id-0123456789";
const pal = (primary: string, bg: string, text: string) => ({
  primary,
  accent: "#0f766e",
  bg,
  surface: bg,
  text,
  muted: "#555555",
  danger: "#b91c1c",
});

const BRANDING = {
  slug: "demo",
  name: "Demo Corp",
  colorScheme: "auto",
  palette: {
    light: pal("#112233", "#ffffff", "#111111"),
    dark: pal("#99aaff", "#101010", "#f0f0f0"),
  },
  radius: 12,
  spacing: 1.25,
  shadow: "md",
  buttonStyle: "outline",
  logoPosition: "left",
  fontFamily: "Inter, sans-serif",
  faviconUrl: "https://cdn.example.com/favicon.ico",
  screens: {
    login: { radius: 0, texts: { es: { loginTitle: "Entrar a Demo" } } },
    consent: { palette: { light: pal("#aa0000", "#ffffff", "#111111") } },
  },
};

function setup(path: string, handler: Handler, dark = false) {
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
  const srv = fakeFetch((c) =>
    c.path === "/v1/tenants/demo/branding" ? { status: 200, body: BRANDING } : handler(c),
  );
  render(
    <App
      api={new GuardianApi(srv.fetch)}
      initial={{ pathname: path, search: `?interaction_id=${ID}` }}
      go={() => undefined}
    />,
  );
}

const server: Handler = (c) =>
  c.method === "GET" && c.path === `/v1/interactions/${ID}`
    ? { status: 200, body: VIEW }
    : undefined;

afterEach(() => {
  vi.unstubAllGlobals();
  document.head.innerHTML = "";
  document.documentElement.removeAttribute("data-gd-scheme");
});

describe("branding en login-ui", () => {
  it("aplica todos los tokens, el favicon y marca la raíz con data-gd-screen", async () => {
    setup("/login", server);
    const heading = await screen.findByRole("heading", { level: 1, name: "Entrar a Demo" });
    const page = heading.closest("[data-gd-screen]");
    expect(page).toHaveAttribute("data-gd-screen", "login");
    expect(page).toHaveClass("gd-page");
    expect(heading.closest("main")).toHaveClass("gd-card");
    const root = document.documentElement;
    await waitFor(() => {
      expect(root.style.getPropertyValue("--gd-primary")).toBe("#112233");
    });
    expect(root.style.getPropertyValue("--gd-radius")).toBe("12px");
    expect(root.style.getPropertyValue("--gd-spacing")).toBe("1.25");
    expect(root.style.getPropertyValue("--gd-font-family")).toBe("Inter, sans-serif");
    expect(root.dataset.gdScheme).toBe("light");
    expect(root.dataset.gdButton).toBe("outline");
    expect(root.dataset.gdLogo).toBe("left");
    expect(document.head.querySelector("link[rel=icon]")).toHaveAttribute(
      "href",
      "https://cdn.example.com/favicon.ico",
    );
    // La fuente solo se carga si su origen está permitido (aquí no hay /theme/config.json).
    expect(document.head.querySelector("link[rel=stylesheet]")).toBeNull();
  });

  it("el override de la pantalla pisa el global solo en su raíz", async () => {
    setup("/login", server);
    const heading = await screen.findByRole("heading", { level: 1, name: "Entrar a Demo" });
    const page = heading.closest<HTMLElement>("[data-gd-screen]");
    await waitFor(() => {
      expect(page?.style.getPropertyValue("--gd-radius")).toBe("0px");
    });
    expect(document.documentElement.style.getPropertyValue("--gd-radius")).toBe("12px");
    // El override no toca el documento (favicon/fuente) ni inventa estilos en línea.
    expect(page?.getAttribute("style")).not.toMatch(/url\(/);
  });

  it("el modo auto sigue prefers-color-scheme: oscuro", async () => {
    setup("/login", server, true);
    await screen.findByRole("heading", { level: 1 });
    await waitFor(() => {
      expect(document.documentElement.dataset.gdScheme).toBe("dark");
    });
    expect(document.documentElement.style.getPropertyValue("--gd-primary")).toBe("#99aaff");
    expect(document.documentElement.style.getPropertyValue("--gd-on-primary")).toBe("#111111");
  });

  it("cada pantalla usa su screenId (consent, error)", async () => {
    setup("/consent", (c) =>
      c.method === "GET" && c.path === `/v1/interactions/${ID}`
        ? { status: 200, body: { ...VIEW, step: "consent" } }
        : undefined,
    );
    const heading = await screen.findByRole("heading", { level: 1 });
    expect(heading.closest("[data-gd-screen]")).toHaveAttribute("data-gd-screen", "consent");
    const page = heading.closest<HTMLElement>("[data-gd-screen]");
    await waitFor(() => {
      expect(page?.style.getPropertyValue("--gd-primary")).toBe("#aa0000");
    });
  });
});
