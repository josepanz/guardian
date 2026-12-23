// "Mi cuenta" (jsdom): perfil, factores (TOTP, passkey), códigos de recuperación (se muestran una
// vez), sesiones, cambio de contraseña, step-up RFC 9470 y sesión BFF. El servidor es un `fetch`
// falso que registra cada llamada; la librería de WebAuthn del navegador está mockeada.
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";
import { AccountApi, parseStepUp } from "./api/account";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

const startRegistration = vi.fn<(o: unknown) => Promise<unknown>>();
vi.mock("@simplewebauthn/browser", () => ({
  browserSupportsWebAuthn: () => true,
  startAuthentication: () => Promise.reject(new Error("no se usa")),
  startRegistration: (o: unknown) => startRegistration(o),
}));

interface Call {
  readonly method: string;
  readonly path: string;
  readonly body: unknown;
}
interface Reply {
  status: number;
  body?: unknown;
  headers?: Record<string, string>;
}
type Handler = (c: Call) => Reply | undefined;

const ME = {
  subject: "u-1",
  email: "ana@example.com",
  displayName: "Ana",
  emailVerified: true,
  hasPassword: true,
  tenant: { id: "t-1", slug: "demo", name: "Demo Corp" },
  mfa: {
    mode: "optional",
    allowedFactors: ["totp", "email", "sms", "webauthn"],
    factors: [] as unknown[],
    recoveryRemaining: 0,
    passkeyLogin: false,
  },
};
const SESSIONS = {
  items: [
    {
      id: "s-cur",
      client: "Mi App",
      createdAt: "2026-01-01T10:00:00Z",
      lastSeenAt: "2026-01-01T10:05:00Z",
      current: true,
    },
    {
      id: "s-old",
      client: "Otra App",
      createdAt: "2026-01-01T09:00:00Z",
      lastSeenAt: "2026-01-01T09:30:00Z",
      current: false,
    },
  ],
};

function setup(
  handler: Handler,
  search = "",
): { calls: Call[]; go: ReturnType<typeof vi.fn<(u: string) => void>> } {
  const calls: Call[] = [];
  const doFetch = (path: string, init: RequestInit = {}): Promise<Response> => {
    const call: Call = {
      method: init.method ?? "GET",
      path,
      body: typeof init.body === "string" ? (JSON.parse(init.body) as unknown) : undefined,
    };
    calls.push(call);
    const defaults: Reply | undefined =
      call.method !== "GET"
        ? undefined
        : call.path === "/v1/me"
          ? { status: 200, body: ME }
          : call.path === "/v1/me/sessions"
            ? { status: 200, body: SESSIONS }
            : undefined;
    const out = handler(call) ?? defaults ?? { status: 404 };
    return Promise.resolve(
      out.status === 204
        ? new Response(null, { status: 204 })
        : new Response(JSON.stringify(out.body ?? {}), {
            status: out.status,
            headers: { "Content-Type": "application/json", ...out.headers },
          }),
    );
  };
  const go = vi.fn<(u: string) => void>();
  render(
    <App accountApi={new AccountApi(doFetch)} initial={{ pathname: "/account", search }} go={go} />,
  );
  return { calls, go };
}

beforeEach(() => {
  startRegistration.mockReset();
  ME.mfa.factors = [];
  ME.mfa.recoveryRemaining = 0;
});

function need(el: HTMLElement | undefined): HTMLElement {
  if (el === undefined) throw new Error("falta el elemento");
  return el;
}

const TOTP_FACTOR = {
  id: "f-1",
  type: "totp",
  label: null,
  destination: null,
  createdAt: "2026-01-01T00:00:00Z",
  usable: true,
};

describe("Mi cuenta: sesión", () => {
  it("sin sesión inicia el login BFF una sola vez, con el cliente por defecto", async () => {
    const { go } = setup((c) => (c.path === "/v1/me" ? { status: 401 } : undefined));
    await waitFor(() => {
      expect(go).toHaveBeenCalledWith(
        "/v1/bff/login?client_id=guardian-account&return_to=%2Faccount",
      );
    });
    expect(go).toHaveBeenCalledTimes(1);
  });

  it("con login=failed muestra el error y un botón; no redirige solo (sin bucle)", async () => {
    const user = userEvent.setup();
    const { go } = setup(
      (c) => (c.path === "/v1/me" ? { status: 401 } : undefined),
      "?login=failed&client_id=mi-cuenta",
    );
    expect(await screen.findByRole("alert")).toHaveTextContent("No pudimos iniciar tu sesión");
    expect(go).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: "Iniciar sesión" }));
    expect(go).toHaveBeenCalledWith("/v1/bff/login?client_id=mi-cuenta&return_to=%2Faccount");
  });

  it("un error del servidor no redirige: avisa", async () => {
    const { go } = setup((c) => (c.path === "/v1/me" ? { status: 500 } : undefined));
    expect(await screen.findByRole("alert")).toBeInTheDocument();
    expect(go).not.toHaveBeenCalled();
  });
});

describe("Mi cuenta: perfil y seguridad", () => {
  it("muestra el perfil, el estado del MFA y los factores activos", async () => {
    ME.mfa.factors = [TOTP_FACTOR, { ...TOTP_FACTOR, id: "f-2", type: "webauthn", label: "Llave" }];
    ME.mfa.recoveryRemaining = 7;
    setup(() => undefined);
    expect(await screen.findByRole("heading", { level: 1, name: "Mi cuenta" })).toBeInTheDocument();
    expect(screen.getByText("ana@example.com")).toBeInTheDocument();
    expect(screen.getByText("Demo Corp")).toBeInTheDocument();
    expect(screen.getByText(/verificación en dos pasos es opcional/i)).toBeInTheDocument();
    const factors = screen.getByRole("list", { name: "Métodos de verificación activos" });
    expect(within(factors).getAllByRole("listitem")).toHaveLength(2);
    expect(within(factors).getByText(/Llave o passkey · Llave/)).toBeInTheDocument();
    expect(screen.getByText("Códigos sin usar: 7.")).toBeInTheDocument();
  });

  it("sin factores y con MFA opcional: ofrece enrolar (resuelve el caso optional sin factores)", async () => {
    setup(() => undefined);
    expect(
      await screen.findByText("Todavía no configuraste ningún método de verificación."),
    ).toBeInTheDocument();
    for (const name of [
      "App autenticadora",
      "Código por correo",
      "Código por SMS",
      "Llave de seguridad o passkey",
    ]) {
      expect(screen.getByRole("button", { name })).toBeInTheDocument();
    }
    expect(screen.getByRole("button", { name: "Generar códigos nuevos" })).toBeDisabled();
  });

  it("no ofrece enrolar si la política es `off` y oculta la contraseña de cuentas federadas", async () => {
    ME.mfa.mode = "off";
    const hadPassword = ME.hasPassword;
    ME.hasPassword = false;
    setup(() => undefined);
    await screen.findByRole("heading", { level: 1, name: "Mi cuenta" });
    expect(screen.queryByRole("button", { name: "App autenticadora" })).not.toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Contraseña" })).not.toBeInTheDocument();
    ME.mfa.mode = "optional";
    ME.hasPassword = hadPassword;
  });
});

describe("Mi cuenta: factores", () => {
  it("enrola una app autenticadora: QR, confirmación con el código y códigos de recuperación una vez", async () => {
    const user = userEvent.setup();
    const { calls } = setup((c) => {
      if (c.path === "/v1/me/factors/totp") {
        return {
          status: 200,
          body: {
            factorId: "f-new",
            otpauthUri: "otpauth://totp/Demo:ana?secret=ABC",
            secret: "ABCDEFGH",
          },
        };
      }
      if (c.path === "/v1/me/factors/totp/confirm") {
        ME.mfa.factors = [TOTP_FACTOR];
        return { status: 200, body: { recoveryCodes: ["aaaa-1111", "bbbb-2222"] } };
      }
      return undefined;
    });
    await user.click(await screen.findByRole("button", { name: "App autenticadora" }));
    expect(await screen.findByRole("img", { name: /Código QR/ })).toBeInTheDocument();
    expect(screen.getByText("ABCDEFGH")).toBeInTheDocument();
    await user.type(screen.getByLabelText("Código"), "123456");
    await user.click(screen.getByRole("button", { name: "Confirmar" }));
    expect(calls.find((c) => c.path === "/v1/me/factors/totp/confirm")?.body).toEqual({
      factorId: "f-new",
      code: "123456",
    });
    const codes = await screen.findByRole("list", { name: "Códigos de recuperación" });
    expect(
      within(codes)
        .getAllByRole("listitem")
        .map((li) => li.textContent),
    ).toEqual(["aaaa-1111", "bbbb-2222"]);
    expect(screen.getByRole("status")).toHaveTextContent("el método quedó activo");
    await user.click(screen.getByRole("button", { name: "Ya los guardé, continuar" }));
    expect(screen.queryByText("aaaa-1111")).not.toBeInTheDocument();
  });

  it("enrola un código por correo: envía, confirma y no muestra códigos si ya había", async () => {
    const user = userEvent.setup();
    const { calls } = setup((c) => {
      if (c.path === "/v1/me/factors/otp")
        return { status: 200, body: { factorId: "f-mail", destination: "a***@example.com" } };
      if (c.path === "/v1/me/factors/otp/confirm") return { status: 200, body: {} };
      return undefined;
    });
    await user.click(await screen.findByRole("button", { name: "Código por correo" }));
    await user.click(screen.getByRole("button", { name: "Enviar código" }));
    expect(calls.find((c) => c.path === "/v1/me/factors/otp")?.body).toEqual({ type: "email" });
    expect(
      await screen.findByText(/Te enviamos un código a a\*\*\*@example.com/),
    ).toBeInTheDocument();
    await user.type(screen.getByLabelText("Código"), "654321");
    await user.click(screen.getByRole("button", { name: "Confirmar" }));
    await waitFor(() => {
      expect(calls.some((c) => c.path === "/v1/me/factors/otp/confirm")).toBe(true);
    });
    expect(screen.queryByRole("list", { name: "Códigos de recuperación" })).not.toBeInTheDocument();
  });

  it("pide el teléfono para SMS", async () => {
    const user = userEvent.setup();
    const { calls } = setup((c) =>
      c.path === "/v1/me/factors/otp"
        ? { status: 200, body: { factorId: "f-sms", destination: "***1234" } }
        : undefined,
    );
    await user.click(await screen.findByRole("button", { name: "Código por SMS" }));
    await user.type(screen.getByLabelText("Teléfono (con código de país)"), "+5491155551234");
    await user.click(screen.getByRole("button", { name: "Enviar código" }));
    expect(calls.find((c) => c.path === "/v1/me/factors/otp")?.body).toEqual({
      type: "sms",
      phone: "+5491155551234",
    });
  });

  it("registra una passkey con la ceremonia del navegador y la etiqueta", async () => {
    const user = userEvent.setup();
    startRegistration.mockResolvedValue({ id: "cred-1", response: {} });
    const { calls } = setup((c) => {
      if (c.path === "/v1/me/factors/webauthn/options")
        return { status: 200, body: { challenge: "ch" } };
      if (c.path === "/v1/me/factors/webauthn/verify")
        return { status: 200, body: { recoveryCodes: ["c-1"] } };
      return undefined;
    });
    await user.click(await screen.findByRole("button", { name: "Llave de seguridad o passkey" }));
    await user.type(screen.getByLabelText("Nombre (opcional)"), "Mi llave");
    await user.click(screen.getByRole("button", { name: "Registrar llave o passkey" }));
    await waitFor(() => {
      expect(calls.find((c) => c.path === "/v1/me/factors/webauthn/verify")?.body).toEqual({
        response: { id: "cred-1", response: {} },
        label: "Mi llave",
      });
    });
    expect(startRegistration).toHaveBeenCalledWith({ optionsJSON: { challenge: "ch" } });
    expect(await screen.findByText("c-1")).toBeInTheDocument();
  });

  it("si el navegador cancela la ceremonia, avisa y no llama a verify", async () => {
    const user = userEvent.setup();
    startRegistration.mockRejectedValue(new Error("NotAllowedError"));
    const { calls } = setup((c) =>
      c.path === "/v1/me/factors/webauthn/options"
        ? { status: 200, body: { challenge: "ch" } }
        : undefined,
    );
    await user.click(await screen.findByRole("button", { name: "Llave de seguridad o passkey" }));
    await user.click(screen.getByRole("button", { name: "Registrar llave o passkey" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "No pudimos completar la configuración",
    );
    expect(calls.some((c) => c.path === "/v1/me/factors/webauthn/verify")).toBe(false);
  });

  it("quita un factor y avisa; un 409 (política exige MFA) muestra el motivo", async () => {
    const user = userEvent.setup();
    ME.mfa.factors = [TOTP_FACTOR];
    let status = 409;
    const { calls } = setup((c) => {
      if (c.method === "DELETE" && c.path === "/v1/me/factors/f-1") return { status };
      return undefined;
    });
    await user.click(await screen.findByRole("button", { name: "Quitar" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("exige al menos un método");
    status = 204;
    await user.click(screen.getByRole("button", { name: "Quitar" }));
    expect(await screen.findByRole("status")).toHaveTextContent("El método se quitó");
    expect(calls.filter((c) => c.method === "DELETE")).toHaveLength(2);
  });

  it("regenera los códigos de recuperación y los muestra una vez", async () => {
    const user = userEvent.setup();
    ME.mfa.factors = [TOTP_FACTOR];
    setup((c) =>
      c.path === "/v1/me/recovery-codes"
        ? { status: 200, body: { recoveryCodes: ["n-1", "n-2"] } }
        : undefined,
    );
    await user.click(await screen.findByRole("button", { name: "Generar códigos nuevos" }));
    expect(await screen.findByText("n-1")).toBeInTheDocument();
    expect(screen.getByText("n-2")).toBeInTheDocument();
  });
});

describe("Mi cuenta: step-up (RFC 9470)", () => {
  const CHALLENGE =
    'Bearer error="insufficient_user_authentication", acr_values="urn:guardian:acr:2", max_age="600"';

  it("si el servidor pide una autenticación más fuerte, ofrece reautenticar con acr_values y max_age", async () => {
    const user = userEvent.setup();
    ME.mfa.factors = [TOTP_FACTOR];
    const { go } = setup((c) =>
      c.path === "/v1/me/factors/totp"
        ? { status: 401, headers: { "WWW-Authenticate": CHALLENGE } }
        : undefined,
    );
    await user.click(await screen.findByRole("button", { name: "App autenticadora" }));
    expect(await screen.findByText(/volver a verificar tu identidad/)).toBeInTheDocument();
    expect(go).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: "Verificar de nuevo" }));
    expect(go).toHaveBeenCalledTimes(1);
    const url = new URL(go.mock.calls[0]?.[0] ?? "", "http://localhost");
    expect(url.pathname).toBe("/v1/bff/login");
    expect(url.searchParams.get("acr_values")).toBe("urn:guardian:acr:2");
    expect(url.searchParams.get("max_age")).toBe("600");
    expect(url.searchParams.get("return_to")).toBe("/account");
  });

  it("parseStepUp solo entiende el desafío de step-up y acota los valores", () => {
    expect(parseStepUp(null)).toBeUndefined();
    expect(parseStepUp('Bearer error="invalid_token"')).toBeUndefined();
    expect(parseStepUp('Bearer error="insufficient_user_authentication"')).toEqual({});
    expect(parseStepUp(CHALLENGE)).toEqual({ acr: "urn:guardian:acr:2", maxAge: 600 });
    expect(parseStepUp('insufficient_user_authentication max_age="9999999999"')).toEqual({});
  });
});

describe("Mi cuenta: sesiones y contraseña", () => {
  it("lista las sesiones marcando la actual, revoca otra y cierra las demás", async () => {
    const user = userEvent.setup();
    const { calls } = setup((c) => {
      if (c.method === "DELETE" && c.path === "/v1/me/sessions/s-old") return { status: 204 };
      if (c.path === "/v1/me/sessions/revoke-others") return { status: 200, body: { revoked: 1 } };
      return undefined;
    });
    const list = await screen.findByRole("list", { name: "Sesiones abiertas" });
    expect(within(list).getByText(/Mi App · esta sesión/)).toBeInTheDocument();
    const rows = within(list).getAllByRole("listitem");
    await user.click(within(need(rows.at(1))).getByRole("button", { name: "Cerrar" }));
    await waitFor(() => {
      expect(calls.some((c) => c.method === "DELETE" && c.path === "/v1/me/sessions/s-old")).toBe(
        true,
      );
    });
    // la revocada sale de la lista al instante: queda solo la actual, y ya no hay "las demás"
    await waitFor(() => {
      expect(within(list).getAllByRole("listitem")).toHaveLength(1);
    });
    expect(screen.queryByRole("button", { name: "Cerrar las demás sesiones" })).toBeNull();
  });

  it("cierra las demás sesiones con una sola llamada", async () => {
    const user = userEvent.setup();
    const { calls } = setup((c) =>
      c.path === "/v1/me/sessions/revoke-others"
        ? { status: 200, body: { revoked: 1 } }
        : undefined,
    );
    await screen.findByRole("list", { name: "Sesiones abiertas" });
    await user.click(screen.getByRole("button", { name: "Cerrar las demás sesiones" }));
    await waitFor(() => {
      expect(calls.some((c) => c.path === "/v1/me/sessions/revoke-others")).toBe(true);
    });
  });

  it("revocar la sesión actual equivale a cerrar sesión", async () => {
    const user = userEvent.setup();
    const { go } = setup((c) =>
      c.method === "DELETE" && c.path === "/v1/me/sessions/s-cur" ? { status: 204 } : undefined,
    );
    const list = await screen.findByRole("list", { name: "Sesiones abiertas" });
    const rows = within(list).getAllByRole("listitem");
    await user.click(within(need(rows.at(0))).getByRole("button", { name: "Cerrar" }));
    await waitFor(() => {
      expect(go).toHaveBeenCalledWith("/logout");
    });
  });

  it("cambia la contraseña; la política (422) y la contraseña actual incorrecta (403) se explican sin texto del servidor", async () => {
    const user = userEvent.setup();
    let reply: Reply = { status: 422, body: { reasons: ["breached"] } };
    const { calls } = setup((c) => (c.path === "/v1/me/password" ? reply : undefined));
    await user.type(await screen.findByLabelText("Contraseña actual"), "actual-123456789");
    await user.type(screen.getByLabelText("Contraseña nueva"), "nueva-123456789");
    await user.click(screen.getByRole("button", { name: "Cambiar contraseña" }));
    expect(await screen.findByText(/apareció en filtraciones conocidas/)).toBeInTheDocument();
    expect(calls.find((c) => c.path === "/v1/me/password")?.body).toEqual({
      currentPassword: "actual-123456789",
      newPassword: "nueva-123456789",
    });
    reply = { status: 403 };
    await user.click(screen.getByRole("button", { name: "Cambiar contraseña" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "La contraseña actual no es correcta",
    );
    reply = { status: 204 };
    await user.click(screen.getByRole("button", { name: "Cambiar contraseña" }));
    expect(await screen.findByRole("status")).toHaveTextContent("Cambiaste tu contraseña");
    expect(screen.getByLabelText("Contraseña actual")).toHaveValue("");
  });

  it("cerrar sesión llama al logout y navega a la pantalla de cierre", async () => {
    const user = userEvent.setup();
    const { calls, go } = setup((c) => (c.path === "/oauth2/logout" ? { status: 204 } : undefined));
    await user.click(await screen.findByRole("button", { name: "Cerrar sesión" }));
    await waitFor(() => {
      expect(go).toHaveBeenCalledWith("/logout");
    });
    expect(calls.some((c) => c.method === "POST" && c.path === "/oauth2/logout")).toBe(true);
  });
});

describe("Mi cuenta: la lista de sesiones se actualiza al instante", () => {
  const ONLY_CURRENT = { items: SESSIONS.items.filter((s) => s.current) };

  it("tras cerrar las demás, la lista queda con la actual y se vuelve a leer del servidor", async () => {
    const user = userEvent.setup();
    let revoked = false;
    const { calls } = setup((c) => {
      if (c.path === "/v1/me/sessions/revoke-others") {
        revoked = true;
        return { status: 200, body: { revoked: 1 } };
      }
      if (c.method === "GET" && c.path === "/v1/me/sessions" && revoked) {
        return { status: 200, body: ONLY_CURRENT };
      }
      return undefined;
    });
    const list = await screen.findByRole("list", { name: "Sesiones abiertas" });
    expect(within(list).getAllByRole("listitem")).toHaveLength(2);
    await user.click(screen.getByRole("button", { name: "Cerrar las demás sesiones" }));
    await waitFor(() => {
      expect(within(list).getAllByRole("listitem")).toHaveLength(1);
    });
    expect(within(list).getByText(/Mi App · esta sesión/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Cerrar las demás sesiones" })).toBeNull();
    // y se refrescó de verdad después de la acción
    const order = calls.map((c) => `${c.method} ${c.path}`);
    const at = order.indexOf("POST /v1/me/sessions/revoke-others");
    expect(order.slice(at + 1)).toContain("GET /v1/me/sessions");
  });

  it("aunque el servidor siga devolviendo la sesión revocada (lectura atrasada), no reaparece", async () => {
    const user = userEvent.setup();
    setup((c) =>
      c.path === "/v1/me/sessions/revoke-others"
        ? { status: 200, body: { revoked: 1 } }
        : undefined,
    ); // GET /v1/me/sessions sigue trayendo las dos
    const list = await screen.findByRole("list", { name: "Sesiones abiertas" });
    await user.click(screen.getByRole("button", { name: "Cerrar las demás sesiones" }));
    await screen.findByText(/Cerramos la sesión/);
    expect(within(list).getAllByRole("listitem")).toHaveLength(1);
    expect(within(list).queryByText(/Otra App/)).toBeNull();
  });

  it("cerrar una sesión puntual también la saca al instante", async () => {
    const user = userEvent.setup();
    setup((c) =>
      c.method === "DELETE" && c.path === "/v1/me/sessions/s-old" ? { status: 204 } : undefined,
    );
    const list = await screen.findByRole("list", { name: "Sesiones abiertas" });
    const rows = within(list).getAllByRole("listitem");
    await user.click(within(need(rows.at(1))).getByRole("button", { name: "Cerrar" }));
    await waitFor(() => {
      expect(within(list).queryByText(/Otra App/)).toBeNull();
    });
  });
});

describe("Mi cuenta: cerrar sesión", () => {
  it("el botón va aparte de «Cambiar contraseña», en su propio bloque al final, y cierra sesión", async () => {
    const user = userEvent.setup();
    const { go } = setup((c) => (c.path === "/oauth2/logout" ? { status: 204 } : undefined));
    const logout = await screen.findByRole("button", { name: "Cerrar sesión" });
    const change = screen.getByRole("button", { name: "Cambiar contraseña" });
    const block = logout.closest(".gd-account-logout");
    expect(block).not.toBeNull();
    // no comparte contenedor con el formulario de contraseña y viene después
    expect(block?.contains(change)).toBe(false);
    expect(change.compareDocumentPosition(logout) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(change.closest("form")?.contains(logout)).toBe(false);
    await user.click(logout);
    await waitFor(() => {
      expect(go).toHaveBeenCalledWith("/logout");
    });
  });

  it("la hoja de estilos separa el bloque (margen y filete) y lo estira en móvil", () => {
    const css = readFileSync(resolve(process.cwd(), "src/styles.css"), "utf8").replace(/\s+/g, " ");
    expect(css).toMatch(/\.gd-account-logout \{[^}]*margin-block-start: calc\(2rem/);
    expect(css).toMatch(/\.gd-account-logout \{[^}]*border-block-start: 1px solid/);
    expect(css).toMatch(
      /@media \(max-width: 40rem\) \{ \.gd-account-logout \.gd-button \{ inline-size: 100%;/,
    );
  });

  it("el perfil parte los textos largos (un correo largo no genera scroll horizontal en móvil)", () => {
    const css = readFileSync(resolve(process.cwd(), "src/styles.css"), "utf8").replace(/\s+/g, " ");
    expect(css).toMatch(/\.gd-profile dd \{[^}]*overflow-wrap: anywhere/);
    expect(css).toMatch(/\.gd-profile dd \{[^}]*min-inline-size: 0/);
  });
});
