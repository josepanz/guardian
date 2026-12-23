// Pantallas de login-ui (jsdom): flujo de login, consentimiento, error genérico, logout, rutas
// reservadas, i18n y accesibilidad básica (labels, foco, región aria-live).
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { App } from "./App";
import { GuardianApi } from "./api/client";
import { fakeFetch, VIEW, type Call, type Handler } from "./test/fakeServer";

const ID = "interaction-id-0123456789";
const RESUME = `http://localhost:3000/oauth2/authorize/resume?interaction_id=${ID}`;

function setup(location: { pathname: string; search?: string }, handler: Handler) {
  const srv = fakeFetch((c) => {
    if (c.path === "/v1/tenants/demo/branding") {
      return {
        status: 200,
        body: {
          slug: "demo",
          name: "Demo Corp",
          logoUrl: "https://cdn.example.com/logo.svg",
          primaryColor: "#112233",
          texts: { es: { loginTitle: "Bienvenida a Demo" }, en: { loginTitle: "Welcome to Demo" } },
        },
      };
    }
    return handler(c);
  });
  const go = vi.fn<(url: string) => void>();
  render(
    <App
      api={new GuardianApi(srv.fetch)}
      initial={{ pathname: location.pathname, search: location.search ?? "" }}
      go={go}
    />,
  );
  return { ...srv, go };
}

const loginServer: Handler = (c) => {
  if (c.method === "GET" && c.path === `/v1/interactions/${ID}`) return { status: 200, body: VIEW };
  if (c.path.endsWith("/login"))
    return { status: 200, body: { next: "resume", resumeUrl: RESUME } };
  return undefined;
};

describe("login", () => {
  it("muestra el formulario con labels reales, aplica branding y envía credenciales con CSRF", async () => {
    const user = userEvent.setup();
    const { calls, go } = setup(
      { pathname: "/login", search: `?interaction_id=${ID}` },
      loginServer,
    );

    expect(
      await screen.findByRole("heading", { level: 1, name: "Bienvenida a Demo" }),
    ).toHaveFocus();
    const email = screen.getByLabelText("Correo electrónico");
    const password = screen.getByLabelText("Contraseña");
    expect(email).toHaveAttribute("type", "email");
    expect(password).toHaveAttribute("type", "password");
    expect(screen.getByText(/Mi App/)).toBeInTheDocument();
    await waitFor(() => {
      expect(document.documentElement.style.getPropertyValue("--gd-primary")).toBe("#112233");
    });
    expect(await screen.findByRole("img", { name: "Demo Corp" })).toHaveAttribute(
      "src",
      "https://cdn.example.com/logo.svg",
    );
    expect(document.querySelector("[data-captcha-slot='login']")).toBeInTheDocument();

    await user.type(email, "ana@example.com");
    await user.type(password, "mi clave larga");
    await user.click(screen.getByRole("button", { name: "Ingresar" }));

    await waitFor(() => {
      expect(go).toHaveBeenCalledWith(`/oauth2/authorize/resume?interaction_id=${ID}`);
    });
    const post = calls.find((c: Call) => c.method === "POST");
    expect(post?.headers["x-csrf-token"]).toBe("csrf-1");
    expect(post?.body).toEqual({ email: "ana@example.com", password: "mi clave larga" });
  });

  it("credenciales inválidas: mensaje genérico en una región aria-live y foco en el correo", async () => {
    const user = userEvent.setup();
    setup({ pathname: "/login", search: `?interaction_id=${ID}` }, (c) =>
      c.path.endsWith("/login") ? { status: 401 } : loginServer(c),
    );
    await user.type(await screen.findByLabelText("Correo electrónico"), "ana@example.com");
    await user.type(screen.getByLabelText("Contraseña"), "x");
    await user.click(screen.getByRole("button", { name: "Ingresar" }));

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Correo o contraseña incorrectos.");
    expect(alert.parentElement).toHaveAttribute("aria-live", "assertive");
    expect(screen.getByLabelText("Correo electrónico")).toHaveFocus();
  });

  it("429, 404 y fallos de red muestran mensajes fijos distintos", async () => {
    for (const [status, text] of [
      [429, /Demasiados intentos/],
      [404, /expiró/],
      [500, /No pudimos completar/],
    ] as const) {
      const user = userEvent.setup();
      setup({ pathname: "/login", search: `?interaction_id=${ID}` }, (c) =>
        c.path.endsWith("/login")
          ? { status, body: { detail: "texto del servidor" } }
          : loginServer(c),
      );
      await user.type(await screen.findByLabelText("Correo electrónico"), "a@example.com");
      await user.type(screen.getByLabelText("Contraseña"), "x");
      await user.click(screen.getByRole("button", { name: "Ingresar" }));
      expect(await screen.findByRole("alert")).toHaveTextContent(text);
      expect(screen.queryByText(/texto del servidor/)).not.toBeInTheDocument();
      cleanup();
    }
  });

  it("si requiere consentimiento navega a /consent sin redirigir al cliente", async () => {
    const user = userEvent.setup();
    const { go } = setup({ pathname: "/login", search: `?interaction_id=${ID}` }, (c) =>
      c.path.endsWith("/login") ? { status: 200, body: { next: "consent" } } : loginServer(c),
    );
    await user.type(await screen.findByLabelText("Correo electrónico"), "a@example.com");
    await user.type(screen.getByLabelText("Contraseña"), "x");
    await user.click(screen.getByRole("button", { name: "Ingresar" }));
    expect(await screen.findByRole("heading", { level: 1 })).toBeInTheDocument();
    await waitFor(() => {
      expect(window.location.pathname).toBe("/consent");
    });
    expect(go).not.toHaveBeenCalled();
  });

  it("una interacción vencida (404) muestra el aviso y no el formulario", async () => {
    setup({ pathname: "/login", search: `?interaction_id=${ID}` }, () => ({ status: 404 }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/expiró/);
    expect(screen.queryByLabelText("Contraseña")).not.toBeInTheDocument();
  });

  it("no ofrece redirigir a un destino que el servidor no deba controlar", async () => {
    const user = userEvent.setup();
    const { go } = setup({ pathname: "/login", search: `?interaction_id=${ID}` }, (c) =>
      c.path.endsWith("/login")
        ? { status: 200, body: { next: "resume", resumeUrl: "https://evil.example.com/steal" } }
        : loginServer(c),
    );
    await user.type(await screen.findByLabelText("Correo electrónico"), "a@example.com");
    await user.type(screen.getByLabelText("Contraseña"), "x");
    await user.click(screen.getByRole("button", { name: "Ingresar" }));
    expect(await screen.findByRole("alert")).toBeInTheDocument();
    expect(go).not.toHaveBeenCalled();
  });
});

describe("consentimiento", () => {
  const consentView = { ...VIEW, step: "consent" };
  const server =
    (next: unknown): Handler =>
    (c) => {
      if (c.method === "GET" && c.path === `/v1/interactions/${ID}`)
        return { status: 200, body: consentView };
      if (c.path.endsWith("/consent")) return { status: 200, body: next };
      return undefined;
    };

  it("lista los permisos traducidos (y los desconocidos como texto) y aprueba", async () => {
    const user = userEvent.setup();
    const { calls, go } = setup(
      { pathname: "/consent", search: `?interaction_id=${ID}` },
      server({ next: "resume", resumeUrl: RESUME }),
    );
    expect(await screen.findByText("Verificar tu identidad")).toBeInTheDocument();
    expect(screen.getByText("Ver tu correo electrónico")).toBeInTheDocument();
    expect(screen.getByText("Acceso adicional: custom:read")).toBeInTheDocument();
    expect(screen.getByRole("list", { name: "Permisos solicitados" })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Permitir" }));
    await waitFor(() => {
      expect(go).toHaveBeenCalledWith(`/oauth2/authorize/resume?interaction_id=${ID}`);
    });
    expect(calls.find((c: Call) => c.path.endsWith("/consent"))?.body).toEqual({ approve: true });
  });

  it("denegar va al redirect de error del cliente", async () => {
    const user = userEvent.setup();
    const { go, calls } = setup(
      { pathname: "/consent", search: `?interaction_id=${ID}` },
      server({ next: "redirect", redirectUrl: "https://app.example.com/cb?error=access_denied" }),
    );
    await user.click(await screen.findByRole("button", { name: "Denegar" }));
    await waitFor(() => {
      expect(go).toHaveBeenCalledWith("https://app.example.com/cb?error=access_denied");
    });
    expect(calls.find((c: Call) => c.path.endsWith("/consent"))?.body).toEqual({ approve: false });
  });

  it("un fallo al registrar la decisión se avisa y se puede reintentar", async () => {
    const user = userEvent.setup();
    setup({ pathname: "/consent", search: `?interaction_id=${ID}` }, (c) =>
      c.path.endsWith("/consent") ? { status: 500 } : server({})(c),
    );
    await user.click(await screen.findByRole("button", { name: "Permitir" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/No pudimos registrar/);
    expect(screen.getByRole("button", { name: "Permitir" })).toBeEnabled();
  });
});

describe("error genérico, rutas reservadas y logout", () => {
  it("error: mensaje fijo, nunca el texto del query; muestra el código de referencia válido", () => {
    setup(
      { pathname: "/error", search: `?error=<b>hack</b>&ref=${"a".repeat(32)}` },
      () => undefined,
    );
    expect(screen.getByRole("alert")).toHaveTextContent("No pudimos completar la solicitud");
    expect(screen.queryByText(/hack/)).not.toBeInTheDocument();
    expect(screen.getByText(/Código de referencia: a{32}/)).toBeInTheDocument();
  });

  it("rutas desconocidas caen en el error genérico", () => {
    setup({ pathname: "/no-existe" }, () => undefined);
    expect(screen.getByRole("heading", { level: 1, name: "Algo salió mal" })).toBeInTheDocument();
  });

  it("/login sin interaction_id explica cómo empezar y solo ofrece Mi cuenta (sin open redirect)", () => {
    const { calls } = setup(
      {
        pathname: "/login",
        search: "?next=https://evil.example.com&redirect_uri=//evil.example.com",
      },
      () => undefined,
    );
    expect(
      screen.getByRole("heading", { level: 1, name: "Iniciá sesión desde la aplicación" }),
    ).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Ir a Mi cuenta" })).toHaveAttribute(
      "href",
      "/account?lang=es",
    );
    for (const a of document.querySelectorAll("a")) {
      expect(a.getAttribute("href")).not.toMatch(/evil|^\/\/|^[a-z]+:/i);
    }
    expect(calls).toHaveLength(0);
  });

  it.each(["mfa", "stepup", "mfa/enroll"])(
    "/%s sin interaction_id cae en el error genérico y sin llamadas al servidor",
    (route) => {
      const { calls } = setup({ pathname: `/${route}` }, () => undefined);
      expect(screen.getByRole("heading", { level: 1, name: "Algo salió mal" })).toBeInTheDocument();
      expect(calls).toHaveLength(0);
    },
  );

  it("logout con sesión: confirma y hace POST con el CSRF de la sesión", async () => {
    const user = userEvent.setup();
    const { calls } = setup({ pathname: "/logout" }, (c) => {
      if (c.path === "/v1/session/csrf") return { status: 200, body: { csrfToken: "sess-csrf" } };
      if (c.path === "/oauth2/logout") return { status: 204 };
      return undefined;
    });
    await user.click(await screen.findByRole("button", { name: "Cerrar sesión" }));
    expect(await screen.findByRole("heading", { name: "Sesión cerrada" })).toBeInTheDocument();
    const post = calls.find((c: Call) => c.path === "/oauth2/logout");
    expect(post?.method).toBe("POST");
    expect(post?.headers["x-csrf-token"]).toBe("sess-csrf");
  });

  it("logout sin sesión muestra directamente que la sesión está cerrada", async () => {
    setup({ pathname: "/logout" }, (c) =>
      c.path === "/v1/session/csrf" ? { status: 401 } : undefined,
    );
    expect(await screen.findByRole("heading", { name: "Sesión cerrada" })).toBeInTheDocument();
  });

  it("logout: si el cierre falla avisa y deja reintentar", async () => {
    const user = userEvent.setup();
    setup({ pathname: "/logout" }, (c) =>
      c.path === "/v1/session/csrf" ? { status: 200, body: { csrfToken: "x" } } : { status: 403 },
    );
    await user.click(await screen.findByRole("button", { name: "Cerrar sesión" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/No pudimos cerrar/);
  });
});

describe("i18n e idioma", () => {
  it("?lang=en muestra los textos en inglés y fija <html lang>", async () => {
    setup({ pathname: "/login", search: `?interaction_id=${ID}&lang=en` }, loginServer);
    expect(await screen.findByLabelText("Email address")).toBeInTheDocument();
    expect(screen.getByLabelText("Password")).toBeInTheDocument();
    expect(
      await screen.findByRole("heading", { level: 1, name: "Welcome to Demo" }),
    ).toBeInTheDocument();
    expect(document.documentElement.lang).toBe("en");
  });

  it("incluye el enlace para saltar al contenido y un único landmark main", () => {
    setup({ pathname: "/error" }, () => undefined);
    expect(screen.getByRole("link", { name: "Ir al contenido principal" })).toHaveAttribute(
      "href",
      "#main",
    );
    expect(screen.getAllByRole("main")).toHaveLength(1);
  });
});
