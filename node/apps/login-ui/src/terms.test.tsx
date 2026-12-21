// Aceptación de términos (jsdom): paso `terms` tras el login (una casilla por documento obligatorio,
// aceptar sigue el `next` del servidor, rechazar vuelve al cliente con `access_denied`), nada se ve
// sin autenticar, los textos del documento son texto y solo se enlazan URL https, el alta exige las
// casillas y "Mi cuenta" lista lo aceptado.
import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";
import { AccountApi } from "./api/account";
import { GuardianApi } from "./api/client";
import { fakeFetch, VIEW, type Handler } from "./test/fakeServer";

const ID = "interaction-id-0123456789";
const RESUME = `http://localhost:3000/oauth2/authorize/resume?interaction_id=${ID}`;
const DENIED = "https://app.example.com/callback?error=access_denied&state=st-1";

afterEach(cleanup);

const TERMS = {
  id: "doc-terms",
  type: "terms",
  version: 3,
  required: true,
  content: {
    es: { url: "https://example.com/terminos", text: "Texto <b>corto</b> en español" },
    en: { text: "Short english text" },
  },
};
const PRIVACY = {
  id: "doc-privacy",
  type: "privacy",
  version: 1,
  required: true,
  content: { es: { url: "javascript:alert(1)" } },
};
const INFO = {
  id: "doc-info",
  type: "privacy",
  version: 2,
  required: false,
  content: { es: { url: "https://example.com/info" } },
};

function setup(location: { pathname: string; search?: string }, handler: Handler, lang = "") {
  const srv = fakeFetch((c) => (c.path.endsWith("/branding") ? { status: 404 } : handler(c)));
  const go = vi.fn<(url: string) => void>();
  render(
    <App
      api={new GuardianApi(srv.fetch)}
      initial={{ pathname: location.pathname, search: `${location.search ?? ""}${lang}` }}
      go={go}
    />,
  );
  return { ...srv, go };
}

const server =
  (
    docs: unknown[],
    accept: { status: number; body?: unknown } = {
      status: 200,
      body: { next: "resume", resumeUrl: RESUME },
    },
  ): Handler =>
  (c) => {
    if (c.method === "GET" && c.path === `/v1/interactions/${ID}`) {
      return { status: 200, body: { ...VIEW, step: "terms" } };
    }
    if (c.path.endsWith("/terms") && c.method === "GET")
      return { status: 200, body: { documents: docs } };
    if (c.path.endsWith("/terms/decline")) {
      return { status: 200, body: { next: "redirect", redirectUrl: DENIED } };
    }
    if (c.path.endsWith("/terms") && c.method === "POST") return accept;
    return undefined;
  };

describe("pantalla de términos", () => {
  it("login con términos pendientes navega a /terms", async () => {
    const user = userEvent.setup();
    setup({ pathname: "/login", search: `?interaction_id=${ID}` }, (c) => {
      if (c.method === "GET" && c.path === `/v1/interactions/${ID}`)
        return { status: 200, body: VIEW };
      if (c.path.endsWith("/login")) return { status: 200, body: { next: "terms" } };
      return server([TERMS])(c);
    });
    await user.type(await screen.findByLabelText("Correo electrónico"), "ana@example.com");
    await user.type(screen.getByLabelText("Contraseña"), "una clave larga 2026");
    await user.click(screen.getByRole("button", { name: "Ingresar" }));
    expect(
      await screen.findByRole("heading", { level: 1, name: "Aceptación de términos" }),
    ).toHaveFocus();
    expect(document.querySelector('[data-gd-screen="terms"]')).not.toBeNull();
  });

  it("ConsentScreen abierta a mano con términos pendientes navega a /terms (no muestra permisos)", async () => {
    setup({ pathname: "/consent", search: `?interaction_id=${ID}` }, server([TERMS]));
    expect(
      await screen.findByRole("heading", { level: 1, name: "Aceptación de términos" }),
    ).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Permitir" })).toBeNull();
    expect(window.location.pathname).toBe("/terms");
  });

  it("aceptar términos con avisos pendientes muestra el aviso antes de continuar", async () => {
    const user = userEvent.setup();
    const handler: Handler = (c) => {
      if (c.path.endsWith("/terms") && c.method === "POST") {
        return { status: 200, body: { next: "notice" } };
      }
      if (c.path.endsWith("/notices")) {
        return {
          status: 200,
          body: {
            passwordExpiresAt: "2027-01-12T12:00:00.000Z",
            passwordDaysRemaining: 10,
            passwordExpiryWarning: true,
            missingName: false,
            continue: { next: "resume", resumeUrl: RESUME },
          },
        };
      }
      return server([TERMS])(c);
    };
    const { go } = setup({ pathname: "/terms", search: `?interaction_id=${ID}` }, handler);
    await user.click(await screen.findByRole("checkbox", { name: /Acepto: Términos de servicio/ }));
    await user.click(screen.getByRole("button", { name: "Aceptar y continuar" }));
    expect(
      await screen.findByRole("heading", { level: 1, name: "Antes de continuar" }),
    ).toBeInTheDocument();
    expect(go).not.toHaveBeenCalled(); // todavía no sigue al cliente: primero el aviso
    await user.click(await screen.findByRole("button", { name: "Más tarde" }));
    await waitFor(() => {
      expect(go).toHaveBeenCalledWith(`/oauth2/authorize/resume?interaction_id=${ID}`);
    });
  });

  it("una casilla por documento obligatorio: no se puede continuar hasta marcarlas todas", async () => {
    const user = userEvent.setup();
    const { go, calls } = setup(
      { pathname: "/terms", search: `?interaction_id=${ID}` },
      server([TERMS, INFO]),
    );
    const submit = await screen.findByRole("button", { name: "Aceptar y continuar" });
    expect(submit).toBeDisabled();
    expect(screen.getAllByRole("checkbox")).toHaveLength(1); // el informativo no tiene casilla
    await user.click(screen.getByRole("checkbox", { name: /Acepto: Términos de servicio/ }));
    expect(submit).toBeEnabled();
    await user.click(submit);
    await waitFor(() => {
      expect(go).toHaveBeenCalledWith(`/oauth2/authorize/resume?interaction_id=${ID}`);
    });
    const post = calls.find((c) => c.method === "POST");
    expect(post?.path).toBe(`/v1/interactions/${ID}/terms`);
    expect(post?.body).toEqual({ accepted: ["doc-terms"] });
    expect(post?.headers["x-csrf-token"]).toBe("csrf-1");
  });

  it("los textos son texto (sin HTML) y solo se enlazan URL https en nueva pestaña", async () => {
    setup({ pathname: "/terms", search: `?interaction_id=${ID}` }, server([TERMS, PRIVACY]));
    await screen.findByRole("button", { name: "Aceptar y continuar" });
    expect(screen.getByText("Texto <b>corto</b> en español")).toBeInTheDocument();
    expect(document.querySelector("li b")).toBeNull();
    const link = screen.getByRole("link", { name: "Leer Términos de servicio" });
    expect(link).toHaveAttribute("href", "https://example.com/terminos");
    expect(link).toHaveAttribute("rel", "noopener noreferrer");
    expect(link).toHaveAttribute("target", "_blank");
    // `javascript:` jamás se convierte en enlace
    expect(screen.queryByRole("link", { name: /Política de privacidad/ })).toBeNull();
    expect(document.querySelector('a[href^="javascript"]')).toBeNull();
  });

  it("elige el idioma activo con respaldo al primero disponible", async () => {
    setup({ pathname: "/terms", search: `?interaction_id=${ID}` }, server([TERMS]), "&lang=en");
    expect(await screen.findByText("Short english text")).toBeInTheDocument();
    expect(screen.getByText("Terms of service (version 3)")).toBeInTheDocument();
  });

  it("rechazar vuelve al cliente con access_denied", async () => {
    const user = userEvent.setup();
    const { go, calls } = setup(
      { pathname: "/terms", search: `?interaction_id=${ID}` },
      server([TERMS]),
    );
    await user.click(await screen.findByRole("button", { name: "Rechazar" }));
    await waitFor(() => {
      expect(go).toHaveBeenCalledWith(DENIED);
    });
    expect(calls.some((c) => c.path.endsWith("/terms/decline") && c.method === "POST")).toBe(true);
  });

  it("si el servidor rechaza la aceptación muestra un error genérico y deja reintentar", async () => {
    const user = userEvent.setup();
    const { go } = setup(
      { pathname: "/terms", search: `?interaction_id=${ID}` },
      server([TERMS], { status: 422, body: { reasons: ["documents"] } }),
    );
    await user.click(await screen.findByRole("checkbox"));
    await user.click(screen.getByRole("button", { name: "Aceptar y continuar" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "No pudimos registrar tu aceptación",
    );
    expect(go).not.toHaveBeenCalled();
    expect(screen.getByRole("button", { name: "Aceptar y continuar" })).toBeEnabled();
  });

  it("sin autenticar (404) no muestra nada de los documentos", async () => {
    setup({ pathname: "/terms", search: `?interaction_id=${ID}` }, (c) =>
      c.path === `/v1/interactions/${ID}` ? { status: 200, body: VIEW } : undefined,
    );
    expect(await screen.findByRole("alert")).toHaveTextContent("expiró");
    expect(screen.queryByRole("checkbox")).toBeNull();
  });

  it("sin interaction_id cae en el error genérico", () => {
    setup({ pathname: "/terms" }, () => undefined);
    expect(document.querySelector('[data-gd-screen="error"]')).not.toBeNull();
  });

  it("si ya no queda nada por aceptar continúa solo", async () => {
    const { go, calls } = setup(
      { pathname: "/terms", search: `?interaction_id=${ID}` },
      server([]),
    );
    await waitFor(() => {
      expect(go).toHaveBeenCalledWith(`/oauth2/authorize/resume?interaction_id=${ID}`);
    });
    expect(calls.find((c) => c.method === "POST")?.body).toEqual({ accepted: [] });
  });
});

describe("alta con casillas de términos", () => {
  const legal =
    (docs: unknown[]): Handler =>
    (c) => {
      if (c.path === "/v1/tenants/demo/legal") return { status: 200, body: { documents: docs } };
      if (c.path === "/v1/tenants/demo/register") return { status: 202, body: {} };
      return undefined;
    };

  it("exige las casillas obligatorias y envía los ids aceptados", async () => {
    const user = userEvent.setup();
    const { calls } = setup(
      { pathname: "/register", search: "?tenant=demo" },
      legal([TERMS, INFO]),
    );
    await screen.findByRole("checkbox", { name: /Acepto: Términos de servicio/ });
    await user.type(screen.getByLabelText("Correo electrónico"), "ana@example.com");
    await user.type(screen.getByLabelText("Contraseña"), "una frase larga y segura");
    const submit = screen.getByRole("button", { name: "Crear cuenta" });
    expect(submit).toBeDisabled();
    await user.click(screen.getByRole("checkbox"));
    await user.click(submit);
    expect(await screen.findByRole("status")).toHaveTextContent(/Si el correo es válido/);
    expect(calls.find((c) => c.method === "POST")?.body).toEqual({
      email: "ana@example.com",
      password: "una frase larga y segura",
      acceptedDocuments: ["doc-terms"],
    });
  });

  it("si el servidor responde TERMS_REQUIRED (422 documents) muestra el mensaje fijo", async () => {
    const user = userEvent.setup();
    setup({ pathname: "/register", search: "?tenant=demo" }, (c) =>
      c.path === "/v1/tenants/demo/register"
        ? { status: 422, body: { reasons: ["documents"] } }
        : undefined,
    );
    await user.type(screen.getByLabelText("Correo electrónico"), "ana@example.com");
    await user.type(screen.getByLabelText("Contraseña"), "una frase larga y segura");
    await user.click(screen.getByRole("button", { name: "Crear cuenta" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("aceptar todos los documentos");
  });
});

describe("Mi cuenta: términos aceptados", () => {
  it("lista versión y fecha de lo aceptado, marca lo viejo y avisa lo pendiente", async () => {
    const fetchMe = (path: string): Response => {
      const ok = (body: unknown): Response =>
        new Response(JSON.stringify(body), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      if (path === "/v1/me") {
        return ok({
          email: "ana@example.com",
          displayName: "Ana",
          hasPassword: true,
          passwordExpiryWarning: false,
          missingName: false,
          tenant: { slug: "demo", name: "Demo" },
          mfa: {
            mode: "off",
            allowedFactors: [],
            factors: [],
            recoveryRemaining: 0,
            passkeyLogin: false,
          },
        });
      }
      if (path === "/v1/me/sessions") return ok({ items: [] });
      if (path === "/v1/me/legal") {
        return ok({
          accepted: [
            {
              documentId: "d1",
              type: "terms",
              version: 1,
              acceptedAt: "2027-01-02T03:04:05.000Z",
              current: false,
            },
          ],
          pending: [{ ...TERMS, version: 2 }],
        });
      }
      return new Response(null, { status: 404 });
    };
    render(
      <App
        accountApi={new AccountApi((path) => Promise.resolve(fetchMe(path)))}
        initial={{ pathname: "/account", search: "" }}
        go={vi.fn()}
      />,
    );
    const section = (await screen.findByRole("heading", { name: "Términos aceptados" })).closest(
      "section",
    );
    if (section === null) throw new Error("sin sección");
    const view = within(section);
    expect(view.getByText(/Términos de servicio: versión 1, aceptada el/)).toBeInTheDocument();
    expect(view.getByText(/hay una versión más nueva/)).toBeInTheDocument();
    expect(
      view.getByText(/Hay una versión nueva de Términos de servicio \(versión 2\)/),
    ).toBeInTheDocument();
  });
});
