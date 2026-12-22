// Selector de idioma y enlaces entre pantallas (jsdom): el idioma se elige en cualquier pantalla,
// se guarda, se refleja en `?lang=` sin perder el resto de la query, y ningún "volver" pierde la
// interacción.
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { App } from "./App";
import { GuardianApi } from "./api/client";
import { LANG_STORAGE_KEY, isLang, readStoredLang } from "./i18n/preference";
import { fakeFetch, VIEW, type Handler } from "./test/fakeServer";

const ID = "interaction-id-0123456789";

function setup(
  pathname: string,
  search: string,
  handler: Handler = () => undefined,
  view: object = VIEW,
) {
  const srv = fakeFetch((c) => {
    if (c.path.endsWith("/branding")) return { status: 404 };
    if (c.path === `/v1/interactions/${ID}`) return { status: 200, body: view };
    return handler(c);
  });
  // La URL real acompaña a la ruta inicial (el selector la actualiza con replaceState).
  window.history.replaceState(null, "", `${pathname}${search}`);
  render(
    <App api={new GuardianApi(srv.fetch)} initial={{ pathname, search }} go={() => undefined} />,
  );
  return srv;
}

describe("selector de idioma", () => {
  it("está en el login, cambia el idioma, lo guarda y conserva interaction_id y tenant en la URL", async () => {
    const user = userEvent.setup();
    setup("/login", `?interaction_id=${ID}&tenant=demo&lang=en`);
    const select = await screen.findByRole("combobox", { name: "Language" });
    expect(select).toHaveValue("en");
    expect(
      within(select)
        .getAllByRole("option")
        .map((o) => o.textContent),
    ).toEqual(["Español", "English", "Português"]);
    await user.selectOptions(select, "pt");
    expect(await screen.findByRole("combobox", { name: "Idioma" })).toHaveValue("pt");
    expect(screen.getByRole("button", { name: "Entrar" })).toBeInTheDocument();
    expect(document.documentElement.lang).toBe("pt");
    expect(window.localStorage.getItem(LANG_STORAGE_KEY)).toBe("pt");
    const q = new URLSearchParams(window.location.search);
    expect(q.get("lang")).toBe("pt");
    expect(q.get("interaction_id")).toBe(ID);
    expect(q.get("tenant")).toBe("demo");
    expect(window.location.pathname).toBe("/login");
  });

  it("sin ?lang= usa la preferencia guardada (gana al navegador); ?lang= gana a la guardada", async () => {
    window.localStorage.setItem(LANG_STORAGE_KEY, "en");
    setup("/login", `?interaction_id=${ID}`);
    expect(await screen.findByRole("combobox", { name: "Language" })).toHaveValue("en");
  });

  it("?lang= explícito gana a la preferencia guardada", async () => {
    window.localStorage.setItem(LANG_STORAGE_KEY, "en");
    setup("/login", `?interaction_id=${ID}&lang=pt`);
    expect(await screen.findByRole("combobox", { name: "Idioma" })).toHaveValue("pt");
  });

  it("ignora una preferencia guardada inválida", async () => {
    window.localStorage.setItem(LANG_STORAGE_KEY, "<script>");
    expect(readStoredLang()).toBeUndefined();
    setup("/login", `?interaction_id=${ID}`);
    expect(await screen.findByRole("combobox", { name: "Idioma" })).toHaveValue("es");
    expect(isLang("fr")).toBe(false);
  });

  it.each([
    ["/register", "?tenant=demo"],
    ["/reset", "?tenant=demo"],
    ["/logout", ""],
    ["/no-existe", ""],
    ["/login", ""],
  ])("también está en %s", async (path, search) => {
    setup(path, search);
    expect(await screen.findByRole("combobox", { name: "Idioma" })).toBeInTheDocument();
  });
});

describe("enlaces que conservan la interacción", () => {
  it("login: 'Olvidé mi contraseña' y 'Crear cuenta' llevan interaction_id, tenant e idioma", async () => {
    setup("/login", `?interaction_id=${ID}&lang=en`);
    const forgot = await screen.findByRole("link", { name: "Forgot my password" });
    const reg = screen.getByRole("link", { name: /Create an account/i });
    for (const [a, path] of [
      [forgot, "/reset"],
      [reg, "/register"],
    ] as const) {
      const url = new URL(a.getAttribute("href") ?? "", "http://x.example.com");
      expect(url.pathname).toBe(path);
      expect(url.searchParams.get("interaction_id")).toBe(ID);
      expect(url.searchParams.get("tenant")).toBe("demo");
      expect(url.searchParams.get("lang")).toBe("en");
    }
  });

  it("login: sin autoregistro en el tenant no ofrece 'Crear una cuenta'", async () => {
    setup("/login", `?interaction_id=${ID}&lang=es`, () => undefined, {
      ...VIEW,
      registrationEnabled: false,
    });
    await screen.findByRole("link", { name: "Olvidé mi contraseña" });
    expect(screen.queryByRole("link", { name: /Crear una cuenta/i })).not.toBeInTheDocument();
  });

  it.each(["/register", "/reset", "/verify-email"])(
    "%s: 'Volver' regresa a /login con la interacción y el idioma",
    async (path) => {
      setup(path, `?tenant=demo&interaction_id=${ID}&lang=pt&token=${"a".repeat(24)}`, (c) =>
        c.method === "POST" ? { status: 202, body: {} } : undefined,
      );
      const links = (await screen.findAllByRole("link")).filter((a) =>
        (a.getAttribute("href") ?? "").startsWith("/login"),
      );
      expect(links.length).toBeGreaterThan(0);
      for (const a of links) {
        expect(a).toHaveAttribute("href", `/login?interaction_id=${ID}&lang=pt`);
      }
    },
  );

  it("sin interacción, 'Volver' va a /login (que explica cómo empezar), no a un error", async () => {
    setup("/register", "?tenant=demo&lang=en");
    const back = await screen.findByRole("link", { name: "Back to sign in" });
    expect(back).toHaveAttribute("href", "/login?lang=en");
  });

  it("la navegación interna conserva el idioma elegido en la URL", async () => {
    const user = userEvent.setup();
    setup("/login", `?interaction_id=${ID}&lang=en`, (c) =>
      c.path.endsWith("/login") && c.method === "POST"
        ? { status: 200, body: { next: "consent" } }
        : undefined,
    );
    await user.type(await screen.findByLabelText("Email address"), "ana@example.com");
    await user.type(screen.getByLabelText("Password"), "mi clave larga");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    await screen.findByRole("heading", { level: 1 });
    const q = new URLSearchParams(window.location.search);
    expect(window.location.pathname).toBe("/consent");
    expect(q.get("interaction_id")).toBe(ID);
    expect(q.get("lang")).toBe("en");
  });
});
