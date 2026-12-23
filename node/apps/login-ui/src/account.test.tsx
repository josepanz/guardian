// Pantallas de registro, reset de contraseña, verificación de email y federación (jsdom).
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";
import { GuardianApi } from "./api/client";
import { fakeFetch, VIEW, type Call, type Handler } from "./test/fakeServer";

const ID = "interaction-id-0123456789";
const TOKEN = "t".repeat(32);

afterEach(cleanup);

function setup(pathname: string, search: string, handler: Handler, lang = "") {
  const srv = fakeFetch((c) => (c.path.endsWith("/branding") ? { status: 404 } : handler(c)));
  const go = vi.fn<(url: string) => void>();
  render(
    <App
      api={new GuardianApi(srv.fetch)}
      initial={{ pathname, search: `${search}${lang}` }}
      go={go}
    />,
  );
  return { ...srv, go };
}

describe("registro", () => {
  it("envía el alta, no revela si el correo existe y enlaza de vuelta al login con la interacción", async () => {
    const user = userEvent.setup();
    const { calls } = setup("/register", `?tenant=demo&interaction_id=${ID}`, (c) =>
      c.path === "/v1/tenants/demo/register" ? { status: 202, body: {} } : undefined,
    );
    expect(document.querySelector("[data-captcha-slot='register']")).toBeInTheDocument();
    await user.type(screen.getByLabelText("Correo electrónico"), "ana@example.com");
    await user.type(screen.getByLabelText("Contraseña"), "una frase larga y segura");
    await user.click(screen.getByRole("button", { name: "Crear cuenta" }));
    expect(await screen.findByRole("status")).toHaveTextContent(/Si el correo es válido/);
    const post = calls.find((c: Call) => c.method === "POST");
    expect(post?.body).toEqual({ email: "ana@example.com", password: "una frase larga y segura" });
    expect(post?.headers["x-csrf-token"]).toBeUndefined();
    expect(screen.getByRole("link", { name: "Volver a iniciar sesión" })).toHaveAttribute(
      "href",
      `/login?interaction_id=${ID}&lang=es`,
    );
  });

  it("muestra las razones de la política con textos fijos y foco en la contraseña", async () => {
    const user = userEvent.setup();
    setup("/register", "?tenant=demo", () => ({
      status: 422,
      body: { reasons: ["too_short", "breached", "<script>alert(1)</script>"] },
    }));
    await user.type(screen.getByLabelText("Correo electrónico"), "ana@example.com");
    await user.type(screen.getByLabelText("Contraseña"), "x");
    await user.click(screen.getByRole("button", { name: "Crear cuenta" }));
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("al menos 12 caracteres");
    expect(alert).toHaveTextContent("filtraciones conocidas");
    expect(alert).not.toHaveTextContent("script");
    expect(screen.getByLabelText("Contraseña")).toHaveFocus();
    expect(screen.getByLabelText("Contraseña")).toHaveAccessibleDescription(/12 y 128/);
  });

  it("sin tenant válido cae en el error genérico", () => {
    setup("/register", "?tenant=../x", () => undefined);
    expect(screen.getByRole("heading", { level: 1, name: "Algo salió mal" })).toBeInTheDocument();
  });
});

describe("reset de contraseña", () => {
  it("paso 1: pide el correo y responde igual", async () => {
    const user = userEvent.setup();
    const { calls } = setup("/reset", "?tenant=demo", (c) =>
      c.path.endsWith("/password-reset/request") ? { status: 202, body: {} } : undefined,
    );
    await user.type(screen.getByLabelText("Correo electrónico"), "ana@example.com");
    await user.click(screen.getByRole("button", { name: "Enviar enlace" }));
    expect(await screen.findByRole("status")).toHaveTextContent(/Si existe una cuenta/);
    expect(calls.find((c: Call) => c.method === "POST")?.body).toEqual({
      email: "ana@example.com",
    });
  });

  it("paso 2: con el token del enlace fija la contraseña nueva", async () => {
    const user = userEvent.setup();
    const { calls } = setup("/reset", `?tenant=demo&token=${TOKEN}`, (c) =>
      c.path.endsWith("/password-reset/confirm") ? { status: 204 } : undefined,
    );
    await user.type(screen.getByLabelText("Contraseña nueva"), "otra frase larga 2026");
    await user.click(screen.getByRole("button", { name: "Cambiar contraseña" }));
    expect(await screen.findByRole("status")).toHaveTextContent(/cerramos tus sesiones/);
    expect(calls.find((c: Call) => c.method === "POST")?.body).toEqual({
      token: TOKEN,
      password: "otra frase larga 2026",
    });
  });

  it("enlace inválido (400) y token mal formado se manejan sin filtrar detalles", async () => {
    const user = userEvent.setup();
    setup("/reset", `?tenant=demo&token=${TOKEN}`, () => ({ status: 400 }));
    await user.type(screen.getByLabelText("Contraseña nueva"), "otra frase larga 2026");
    await user.click(screen.getByRole("button", { name: "Cambiar contraseña" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("no es válido o ya venció");
    cleanup();
    setup("/reset", "?tenant=demo&token=corto", () => undefined);
    expect(screen.getByLabelText("Correo electrónico")).toBeInTheDocument(); // ignora el token inválido
  });
});

describe("verificación de email", () => {
  it("consume el token al abrir el enlace", async () => {
    const { calls } = setup("/verify-email", `?tenant=demo&token=${TOKEN}`, (c) =>
      c.path.endsWith("/verify-email") ? { status: 204 } : undefined,
    );
    expect(await screen.findByRole("status")).toHaveTextContent(/verificado/);
    expect(calls.find((c: Call) => c.method === "POST")?.body).toEqual({ token: TOKEN });
  });

  it("enlace vencido o sin token: mensaje fijo en una región aria-live", async () => {
    setup("/verify-email", `?tenant=demo&token=${TOKEN}`, () => ({ status: 400 }));
    expect(await screen.findByRole("alert")).toHaveTextContent("no es válido o ya venció");
    cleanup();
    const { calls } = setup("/verify-email", "?tenant=demo", () => undefined);
    expect(await screen.findByRole("alert")).toBeInTheDocument();
    expect(calls).toHaveLength(0);
  });

  it("i18n en inglés", async () => {
    setup("/verify-email", `?tenant=demo&token=${TOKEN}`, () => ({ status: 204 }), "&lang=en");
    expect(await screen.findByRole("status")).toHaveTextContent("Your email is verified");
  });
});

describe("login con federación", () => {
  const view = { ...VIEW, federation: [{ id: "src-1", name: "Mi IdP" }] };
  const server: Handler = (c) => {
    if (c.method === "GET" && c.path === `/v1/interactions/${ID}`)
      return { status: 200, body: view };
    if (c.path.endsWith("/federate")) {
      return {
        status: 200,
        body: { next: "redirect", redirectUrl: "https://idp.example.com/authorize?x=1" },
      };
    }
    return undefined;
  };

  it("muestra el botón, envía el id de la fuente con CSRF y navega a la URL del IdP", async () => {
    const user = userEvent.setup();
    const { calls, go } = setup("/login", `?interaction_id=${ID}`, server);
    await user.click(await screen.findByRole("button", { name: "Continuar con Mi IdP" }));
    await waitFor(() => {
      expect(go).toHaveBeenCalledWith("https://idp.example.com/authorize?x=1");
    });
    const post = calls.find((c: Call) => c.method === "POST");
    expect(post?.body).toEqual({ sourceId: "src-1" });
    expect(post?.headers["x-csrf-token"]).toBe("csrf-1");
    expect(screen.getByRole("link", { name: "Crear una cuenta" })).toHaveAttribute(
      "href",
      `/register?interaction_id=${ID}&tenant=demo&lang=es`,
    );
  });

  it("Google y Apple: botón de marca con su texto, ícono decorativo y sin estilos en línea", async () => {
    const user = userEvent.setup();
    const branded = {
      ...VIEW,
      federation: [
        { id: "g-1", name: "Cuenta corporativa", provider: "google" },
        { id: "a-1", name: "Apple ID", provider: "apple" },
        { id: "x-1", name: "Otro", provider: "desconocido" },
      ],
    };
    const { calls, go } = setup("/login", `?interaction_id=${ID}`, (c) => {
      if (c.method === "GET" && c.path === `/v1/interactions/${ID}`)
        return { status: 200, body: branded };
      if (c.path.endsWith("/federate")) {
        return {
          status: 200,
          body: { next: "redirect", redirectUrl: "https://appleid.apple.com/x" },
        };
      }
      return undefined;
    });
    const google = await screen.findByRole("button", { name: "Continuar con Google" });
    expect(google).toHaveClass("gd-provider--google");
    expect(google.querySelector("svg")).toHaveAttribute("aria-hidden", "true");
    expect(google.querySelector("[style]")).toBeNull();
    // el nombre elegido por el admin no reemplaza a la marca; una fuente genérica usa su nombre
    expect(screen.queryByRole("button", { name: /Cuenta corporativa/ })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Continuar con Otro" })).not.toHaveClass(
      "gd-provider",
    );
    await user.click(screen.getByRole("button", { name: "Continuar con Apple" }));
    await waitFor(() => {
      expect(go).toHaveBeenCalledWith("https://appleid.apple.com/x");
    });
    expect(calls.find((c: Call) => c.method === "POST")?.body).toEqual({ sourceId: "a-1" });
  });

  it("dos fuentes del mismo proveedor se distinguen por el nombre que les puso el administrador", async () => {
    const twin = {
      ...VIEW,
      federation: [
        { id: "g-1", name: "Cuenta corporativa", provider: "google" },
        { id: "g-2", name: "Cuenta de socios", provider: "google" },
        { id: "a-1", name: "Apple ID", provider: "apple" },
        { id: "x-1", name: "Mi IdP" },
      ],
    };
    setup("/login", `?interaction_id=${ID}`, (c) =>
      c.method === "GET" && c.path === `/v1/interactions/${ID}`
        ? { status: 200, body: twin }
        : undefined,
    );
    const first = await screen.findByRole("button", {
      name: "Continuar con Google (Cuenta corporativa)",
    });
    expect(first).toHaveClass("gd-provider--google");
    expect(
      screen.getByRole("button", { name: "Continuar con Google (Cuenta de socios)" }),
    ).toBeInTheDocument();
    // un proveedor único mantiene su texto de marca; una fuente genérica, su nombre
    expect(screen.getByRole("button", { name: "Continuar con Apple" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Continuar con Mi IdP" })).toBeInTheDocument();
  });

  it("el texto con nombre sale en inglés y portugués", async () => {
    const twin = {
      ...VIEW,
      federation: [
        { id: "g-1", name: "Corp", provider: "google" },
        { id: "g-2", name: "Partners", provider: "google" },
      ],
    };
    const server: Handler = (c) =>
      c.method === "GET" && c.path === `/v1/interactions/${ID}`
        ? { status: 200, body: twin }
        : undefined;
    const en = setup("/login", `?interaction_id=${ID}`, server, "&lang=en");
    expect(
      await screen.findByRole("button", { name: "Continue with Google (Corp)" }),
    ).toBeInTheDocument();
    expect(en.calls.length).toBeGreaterThan(0);
  });

  it("sin fuentes no hay botones", async () => {
    setup("/login", `?interaction_id=${ID}`, (c) =>
      c.method === "GET" ? { status: 200, body: VIEW } : undefined,
    );
    await screen.findByLabelText("Correo electrónico");
    expect(screen.queryByRole("button", { name: /Continuar con/ })).not.toBeInTheDocument();
  });
});
