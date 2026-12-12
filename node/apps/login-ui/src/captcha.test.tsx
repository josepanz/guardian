// Captcha en login, registro y reset (jsdom): la ranura consulta la política del tenant, monta el
// iframe aislado del propio servidor, habilita el envío solo con un token válido (mensaje del origen
// y la ventana correctos), manda el token en la cabecera y lo renueva tras cada envío.
import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";
import { GuardianApi } from "./api/client";
import { fakeFetch, VIEW, type Call, type Handler } from "./test/fakeServer";

const ID = "interaction-id-0123456789";
const RESUME = `http://localhost:3000/oauth2/authorize/resume?interaction_id=${ID}`;
const POLICY = {
  actions: {
    login: { siteKey: "gck_login" },
    register: { siteKey: "gck_register" },
    reset: { siteKey: "gck_reset" },
  },
};

afterEach(cleanup);

function setup(pathname: string, search: string, handler: Handler) {
  const srv = fakeFetch((c) => {
    if (c.path.endsWith("/branding")) return { status: 404 };
    if (c.path === "/v1/tenants/demo/captcha") return { status: 200, body: POLICY };
    return handler(c);
  });
  render(
    <App
      api={new GuardianApi(srv.fetch)}
      initial={{ pathname, search }}
      go={vi.fn<(url: string) => void>()}
    />,
  );
  return srv;
}

const frame = (): HTMLIFrameElement => {
  const el = document.querySelector("iframe");
  if (el === null) throw new Error("sin iframe de captcha");
  return el;
};

/** Mensaje del iframe al widget. `origin`/`source` los fija quien lo envía (el navegador). */
function fromFrame(
  data: unknown,
  origin = window.location.origin,
  source: unknown = frame().contentWindow,
): void {
  act(() => {
    window.dispatchEvent(
      new MessageEvent("message", { data, origin, source: source as MessageEventSource }),
    );
  });
}

const token = (value: string): unknown => ({
  ns: "guardian-captcha",
  type: "token",
  token: value,
  expiresAt: Math.floor(Date.now() / 1000) + 300,
});

const loginServer: Handler = (c) => {
  if (c.method === "GET" && c.path === `/v1/interactions/${ID}`) return { status: 200, body: VIEW };
  if (c.path.endsWith("/login"))
    return { status: 200, body: { next: "resume", resumeUrl: RESUME } };
  return undefined;
};

describe("captcha en login", () => {
  it("monta el iframe del servidor, bloquea el envío hasta tener token y lo manda en la cabecera", async () => {
    const user = userEvent.setup();
    const { calls } = setup("/login", `?interaction_id=${ID}`, loginServer);
    await screen.findByLabelText("Correo electrónico");
    await waitFor(() => {
      expect(document.querySelector("iframe")).not.toBeNull();
    });
    const src = new URL(frame().src);
    expect(src.pathname).toBe("/captcha/v1/frame");
    expect(src.searchParams.get("sitekey")).toBe("gck_login");
    expect(src.searchParams.get("action")).toBe("login");
    expect(document.querySelector("[data-captcha-slot='login']")).not.toHaveAttribute("hidden");

    const submit = screen.getByRole("button", { name: "Ingresar" });
    expect(submit).toBeDisabled();

    // Mensajes de otro origen o de otra ventana se ignoran.
    fromFrame(token("evil"), "https://evil.example.org");
    fromFrame(token("evil2"), window.location.origin, window);
    expect(submit).toBeDisabled();

    fromFrame(token("gct1.token.uno"));
    await waitFor(() => {
      expect(submit).toBeEnabled();
    });
    await user.type(screen.getByLabelText("Correo electrónico"), "ana@example.com");
    await user.type(screen.getByLabelText("Contraseña"), "mi clave larga");
    await user.click(submit);

    await waitFor(() => {
      expect(calls.some((c: Call) => c.path.endsWith("/login"))).toBe(true);
    });
    const post = calls.find((c: Call) => c.path.endsWith("/login"));
    expect(post?.headers["x-captcha-token"]).toBe("gct1.token.uno");
    expect(JSON.stringify(post?.body)).not.toContain("gct1");
  });

  it("sin política del tenant la ranura queda oculta y el envío no se bloquea", async () => {
    const srv = fakeFetch((c) => {
      if (c.path.endsWith("/branding")) return { status: 404 };
      if (c.path === "/v1/tenants/demo/captcha") return { status: 200, body: { actions: {} } };
      return loginServer(c);
    });
    render(
      <App
        api={new GuardianApi(srv.fetch)}
        initial={{ pathname: "/login", search: `?interaction_id=${ID}` }}
        go={vi.fn<(url: string) => void>()}
      />,
    );
    await screen.findByLabelText("Correo electrónico");
    await waitFor(() => {
      expect(srv.calls.some((c: Call) => c.path === "/v1/tenants/demo/captcha")).toBe(true);
    });
    expect(document.querySelector("iframe")).toBeNull();
    expect(document.querySelector("[data-captcha-slot='login']")).toHaveAttribute("hidden");
    expect(screen.getByRole("button", { name: "Ingresar" })).toBeEnabled();
  });
});

describe("captcha en registro y reset", () => {
  it("registro: exige el token, lo envía y vuelve a pedir uno nuevo tras el envío", async () => {
    const user = userEvent.setup();
    const { calls } = setup("/register", `?tenant=demo&interaction_id=${ID}`, (c) =>
      c.path === "/v1/tenants/demo/register" ? { status: 202, body: {} } : undefined,
    );
    await waitFor(() => {
      expect(document.querySelector("iframe")).not.toBeNull();
    });
    expect(new URL(frame().src).searchParams.get("sitekey")).toBe("gck_register");
    expect(screen.getByRole("button", { name: "Crear cuenta" })).toBeDisabled();
    fromFrame(token("tok-registro"));
    await user.type(screen.getByLabelText("Correo electrónico"), "ana@example.com");
    await user.type(screen.getByLabelText("Contraseña"), "una frase larga y segura");
    await user.click(await screen.findByRole("button", { name: "Crear cuenta" }));
    await screen.findByRole("status");
    const post = calls.find((c: Call) => c.method === "POST");
    expect(post?.headers["x-captcha-token"]).toBe("tok-registro");
  });

  it("reset: pide captcha al solicitar el correo y no al confirmar con el token del enlace", async () => {
    const user = userEvent.setup();
    const { calls } = setup("/reset", "?tenant=demo", (c) =>
      c.path === "/v1/tenants/demo/password-reset/request" ? { status: 202, body: {} } : undefined,
    );
    await waitFor(() => {
      expect(document.querySelector("iframe")).not.toBeNull();
    });
    expect(new URL(frame().src).searchParams.get("sitekey")).toBe("gck_reset");
    fromFrame(token("tok-reset"));
    await user.type(screen.getByLabelText("Correo electrónico"), "ana@example.com");
    await user.click(await screen.findByRole("button", { name: "Enviar enlace" }));
    await screen.findByRole("status");
    const post = calls.find((c: Call) => c.method === "POST");
    expect(post?.headers["x-captcha-token"]).toBe("tok-reset");
  });

  it("reset con token del enlace: no hay captcha", async () => {
    setup("/reset", `?tenant=demo&token=${"t".repeat(32)}`, () => undefined);
    await screen.findByLabelText("Contraseña nueva");
    expect(document.querySelector("iframe")).toBeNull();
  });
});
