// Captcha en login, registro y reset (jsdom): la ranura consulta la política del tenant, monta el
// iframe aislado del propio servidor, habilita el envío solo con un token válido (mensaje del origen
// y la ventana correctos), manda el token en la cabecera y lo renueva tras cada envío.
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";
import { GuardianApi } from "./api/client";
import { CAPTCHA_WAIT_MS } from "./components/useCaptchaGate";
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
  it("monta el iframe del servidor, espera el token al enviar y lo manda en la cabecera", async () => {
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

    await user.type(screen.getByLabelText("Correo electrónico"), "ana@example.com");
    await user.type(screen.getByLabelText("Contraseña"), "mi clave larga");
    expect(screen.getByText("Verificando que sos una persona…")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Ingresar" }));
    const waiting = screen.getByRole("button", { name: "Verificando…" });
    expect(waiting).toBeDisabled();

    // Mensajes de otro origen o de otra ventana se ignoran.
    fromFrame(token("evil"), "https://evil.example.org");
    fromFrame(token("evil2"), window.location.origin, window);
    expect(calls.some((c: Call) => c.path.endsWith("/login"))).toBe(false);

    const first = frame();
    fromFrame(token("gct1.token.uno"));
    await waitFor(() => {
      expect(calls.some((c: Call) => c.path.endsWith("/login"))).toBe(true);
    });
    const post = calls.find((c: Call) => c.path.endsWith("/login"));
    expect(post?.headers["x-captcha-token"]).toBe("gct1.token.uno");
    expect(JSON.stringify(post?.body)).not.toContain("gct1");
    expect(post?.body).not.toHaveProperty("website");
    // El token se usó: el widget se monta de nuevo.
    await waitFor(() => {
      expect(frame()).not.toBe(first);
    });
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

const interactive = (needed: boolean): unknown => ({
  ns: "guardian-captcha",
  type: "interactive",
  needed,
});

async function filledLogin() {
  const user = userEvent.setup();
  const srv = setup("/login", `?interaction_id=${ID}`, loginServer);
  await screen.findByLabelText("Correo electrónico");
  await waitFor(() => {
    expect(document.querySelector("iframe")).not.toBeNull();
  });
  await user.type(screen.getByLabelText("Correo electrónico"), "ana@example.com");
  await user.type(screen.getByLabelText("Contraseña"), "mi clave larga");
  const submit = () => user.click(screen.getByRole("button", { name: "Ingresar" }));
  const posted = () => srv.calls.find((c: Call) => c.path.endsWith("/login"));
  return { user, submit, posted };
}

describe("estado del captcha al enviar", () => {
  it("si la casilla está a la vista, pide completarla", async () => {
    const h = await filledLogin();
    fromFrame(interactive(true));
    await h.submit();
    expect(screen.getByRole("alert")).toHaveTextContent(
      "Completá la verificación antes de continuar.",
    );
    expect(h.posted()).toBeUndefined();
  });

  it("si tarda más de 15 s, lo dice y ofrece reintentar con un widget nuevo", async () => {
    const h = await filledLogin();
    vi.useFakeTimers();
    try {
      fireEvent.click(screen.getByRole("button", { name: "Ingresar" }));
      await act(() => vi.advanceTimersByTimeAsync(CAPTCHA_WAIT_MS));
      expect(screen.getByRole("alert")).toHaveTextContent("La verificación está tardando.");
      const before = frame();
      fireEvent.click(screen.getByRole("button", { name: "Reintentar" }));
      expect(frame()).not.toBe(before);
      expect(h.posted()).toBeUndefined();
    } finally {
      vi.useRealTimers();
    }
  });

  it("si el widget falla: estado de fallo, mensaje propio y Reintentar", async () => {
    const h = await filledLogin();
    fromFrame({ ns: "guardian-captcha", type: "error", code: "failed" });
    fromFrame(interactive(true));
    expect(screen.getByText("No pudimos verificarte.")).toBeInTheDocument();
    await h.submit();
    expect(screen.getByRole("alert")).toHaveTextContent("La verificación falló.");
    await h.user.click(screen.getByRole("button", { name: "Reintentar" }));
    expect(screen.getByText("Verificando que sos una persona…")).toBeInTheDocument();
  });

  it("el señuelo está fuera del alcance de la persona y solo viaja si trae valor", async () => {
    const h = await filledLogin();
    const trap = document.querySelector<HTMLInputElement>("input[name=website]");
    expect(trap?.tabIndex).toBe(-1);
    expect(trap?.autocomplete).toBe("off");
    expect(trap?.closest("[aria-hidden=true]")).not.toBeNull();
    if (trap !== null) trap.value = "https://bot.example.com";
    fromFrame(token("tok"));
    await h.submit();
    await waitFor(() => {
      expect(h.posted()).toBeDefined();
    });
    expect(h.posted()?.body).toHaveProperty("website", "https://bot.example.com");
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
    fromFrame(token("tok-registro"));
    // El éxito no se repite a la vista: queda el ícono y el texto solo para lectores de pantalla.
    expect(screen.getByText("Listo, ya podés continuar.")).toHaveClass("gd-captcha-quiet");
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
