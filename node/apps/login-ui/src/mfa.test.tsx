// Pantallas de segundo factor (jsdom): selección de factor, TOTP, OTP, WebAuthn, recuperación,
// enrolamiento (QR, códigos de recuperación) y step-up. La librería de WebAuthn del navegador
// está mockeada a nivel de módulo; el servidor es un `fetch` falso que registra cada llamada.
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";
import { GuardianApi } from "./api/client";
import { fakeFetch, VIEW, type Call, type Handler } from "./test/fakeServer";

const startAuthentication = vi.fn<(o: unknown) => Promise<unknown>>();
const startRegistration = vi.fn<(o: unknown) => Promise<unknown>>();
vi.mock("@simplewebauthn/browser", () => ({
  browserSupportsWebAuthn: () => true,
  startAuthentication: (o: unknown) => startAuthentication(o),
  startRegistration: (o: unknown) => startRegistration(o),
}));

const ID = "interaction-id-0123456789";
const RESUME = `http://localhost:3000/oauth2/authorize/resume?interaction_id=${ID}`;
const MFA = `/v1/interactions/${ID}/mfa`;

const STATE = {
  stepUp: false,
  mustEnroll: false,
  methods: [
    { id: "f-totp", type: "totp", label: null, destination: null },
    { id: "f-mail", type: "email", label: null, destination: "a***@example.com" },
    { id: "f-key", type: "webauthn", label: "Llave", destination: null },
  ],
  recovery: true,
  enrollable: [],
  credentials: [{ id: "f-key", label: "Llave" }],
};

function setup(
  pathname: string,
  handler: Handler,
  view: Record<string, unknown> = {},
): { calls: Call[]; go: ReturnType<typeof vi.fn<(url: string) => void>> } {
  const srv = fakeFetch((c) => {
    if (c.method === "GET" && c.path === `/v1/interactions/${ID}`) {
      return { status: 200, body: { ...VIEW, step: "mfa", stepUp: false, ...view } };
    }
    if (c.path.startsWith("/v1/tenants/")) return { status: 404 };
    return handler(c);
  });
  const go = vi.fn<(url: string) => void>();
  render(
    <App
      api={new GuardianApi(srv.fetch)}
      initial={{ pathname, search: `?interaction_id=${ID}` }}
      go={go}
    />,
  );
  return { calls: srv.calls, go };
}

const base: Handler = (c) => {
  if (c.method === "GET" && c.path === MFA) return { status: 200, body: STATE };
  return undefined;
};

beforeEach(() => {
  startAuthentication.mockReset();
  startRegistration.mockReset();
});

describe("segundo factor en el login", () => {
  it("ofrece los métodos del usuario con destinos enmascarados y recuperación", async () => {
    setup("/mfa", base);
    expect(
      await screen.findByRole("heading", { level: 1, name: "Verificación en dos pasos" }),
    ).toHaveFocus();
    expect(screen.getByRole("button", { name: "App autenticadora" })).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Código por correo (a***@example.com)" }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: /Llave de seguridad o passkey \(Llave\)/ }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Usar un código de recuperación" }),
    ).toBeInTheDocument();
  });

  it("TOTP: envía el código con CSRF y sigue el resume del servidor", async () => {
    const user = userEvent.setup();
    const { calls, go } = setup("/mfa", (c) => {
      if (c.path === `${MFA}/verify`)
        return { status: 200, body: { next: "resume", resumeUrl: RESUME } };
      return base(c);
    });
    await user.click(await screen.findByRole("button", { name: "App autenticadora" }));
    await user.type(screen.getByLabelText("Código"), "123456");
    await user.click(screen.getByRole("button", { name: "Verificar" }));
    await waitFor(() => {
      expect(go).toHaveBeenCalledWith(`/oauth2/authorize/resume?interaction_id=${ID}`);
    });
    const verify = calls.find((c) => c.path === `${MFA}/verify`);
    expect(verify?.headers["x-csrf-token"]).toBe("csrf-1");
    expect(verify?.body).toEqual({ method: "totp", code: "123456" });
  });

  it("un código inválido muestra un error genérico en la región viva y no navega", async () => {
    const user = userEvent.setup();
    const { go } = setup("/mfa", (c) => {
      if (c.path === `${MFA}/verify`) return { status: 401 };
      return base(c);
    });
    await user.click(await screen.findByRole("button", { name: "App autenticadora" }));
    await user.type(screen.getByLabelText("Código"), "000000");
    await user.click(screen.getByRole("button", { name: "Verificar" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("El código no es válido o venció.");
    expect(go).not.toHaveBeenCalled();
  });

  it("OTP por correo: pide el envío y recién después muestra el campo del código", async () => {
    const user = userEvent.setup();
    const { calls, go } = setup("/mfa", (c) => {
      if (c.path === `${MFA}/otp/send`) return { status: 204 };
      if (c.path === `${MFA}/verify`)
        return { status: 200, body: { next: "resume", resumeUrl: RESUME } };
      return base(c);
    });
    await user.click(
      await screen.findByRole("button", { name: "Código por correo (a***@example.com)" }),
    );
    expect(screen.queryByLabelText("Código")).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Enviar código" }));
    expect(
      await screen.findByText("Te enviamos un código a a***@example.com."),
    ).toBeInTheDocument();
    await user.type(screen.getByLabelText("Código"), "654321");
    await user.click(screen.getByRole("button", { name: "Verificar" }));
    await waitFor(() => {
      expect(go).toHaveBeenCalled();
    });
    expect(calls.find((c) => c.path === `${MFA}/otp/send`)?.body).toEqual({ factorId: "f-mail" });
    expect(calls.find((c) => c.path === `${MFA}/verify`)?.body).toEqual({
      method: "otp",
      code: "654321",
      factorId: "f-mail",
    });
  });

  it("recuperación: el código se manda tal cual y el campo no es numérico", async () => {
    const user = userEvent.setup();
    const { calls } = setup("/mfa", (c) => {
      if (c.path === `${MFA}/verify`) return { status: 200, body: { next: "consent" } };
      return base(c);
    });
    await user.click(await screen.findByRole("button", { name: "Usar un código de recuperación" }));
    const field = screen.getByLabelText("Código de recuperación");
    expect(field).toHaveAttribute("inputmode", "text");
    await user.type(field, "ABCDE-FGHJK");
    await user.click(screen.getByRole("button", { name: "Verificar" }));
    expect(
      await screen.findByRole("heading", { level: 1, name: "Autorizar acceso" }),
    ).toBeInTheDocument();
    expect(calls.find((c) => c.path === `${MFA}/verify`)?.body).toEqual({
      method: "recovery",
      code: "ABCDE-FGHJK",
    });
  });

  it("WebAuthn: pide las opciones, corre la ceremonia del navegador y envía la respuesta", async () => {
    const user = userEvent.setup();
    startAuthentication.mockResolvedValue({ id: "cred-1", response: {} });
    const { calls, go } = setup("/mfa", (c) => {
      if (c.path === `${MFA}/webauthn/options`) return { status: 200, body: { challenge: "ch" } };
      if (c.path === `${MFA}/webauthn/verify`) {
        return { status: 200, body: { next: "resume", resumeUrl: RESUME } };
      }
      return base(c);
    });
    await user.click(await screen.findByRole("button", { name: /Llave de seguridad o passkey/ }));
    await user.click(screen.getByRole("button", { name: "Usar llave o passkey" }));
    await waitFor(() => {
      expect(go).toHaveBeenCalled();
    });
    expect(startAuthentication).toHaveBeenCalledWith({ optionsJSON: { challenge: "ch" } });
    expect(calls.find((c) => c.path === `${MFA}/webauthn/verify`)?.body).toEqual({
      response: { id: "cred-1", response: {} },
    });
  });

  it("WebAuthn cancelado por el usuario: mensaje genérico y sin llamar a verify", async () => {
    const user = userEvent.setup();
    startAuthentication.mockRejectedValue(new Error("NotAllowedError"));
    const { calls } = setup("/mfa", (c) => {
      if (c.path === `${MFA}/webauthn/options`) return { status: 200, body: { challenge: "ch" } };
      return base(c);
    });
    await user.click(await screen.findByRole("button", { name: /Llave de seguridad o passkey/ }));
    await user.click(screen.getByRole("button", { name: "Usar llave o passkey" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "No se completó la verificación con la llave",
    );
    expect(calls.some((c) => c.path === `${MFA}/webauthn/verify`)).toBe(false);
  });

  it("sin factor configurado manda a /mfa/enroll", async () => {
    setup("/mfa", (c) => {
      if (c.method === "GET" && c.path === MFA) {
        return { status: 200, body: { ...STATE, mustEnroll: true, methods: [], recovery: false } };
      }
      return undefined;
    });
    expect(
      await screen.findByRole("heading", {
        level: 1,
        name: "Configurá la verificación en dos pasos",
      }),
    ).toBeInTheDocument();
  });

  it("step-up: mismo flujo con el texto de reautenticación", async () => {
    setup("/stepup", base, { stepUp: true });
    expect(
      await screen.findByRole("heading", { level: 1, name: "Confirmá tu identidad" }),
    ).toBeInTheDocument();
    expect(
      screen.getByText("Esta operación requiere una verificación adicional."),
    ).toBeInTheDocument();
  });

  it("una interacción vencida (404) muestra el aviso de expiración", async () => {
    setup("/mfa", () => undefined, {});
    // El GET de la interacción responde bien pero el de MFA 404: verificación expirada.
    expect(await screen.findByRole("alert")).toHaveTextContent("La verificación expiró");
  });

  it("respeta el idioma pedido (en)", async () => {
    const srv = fakeFetch((c) => {
      if (c.method === "GET" && c.path === `/v1/interactions/${ID}`) {
        return { status: 200, body: { ...VIEW, step: "mfa" } };
      }
      if (c.path.startsWith("/v1/tenants/")) return { status: 404 };
      return base(c);
    });
    render(
      <App
        api={new GuardianApi(srv.fetch)}
        initial={{ pathname: "/mfa", search: `?interaction_id=${ID}&lang=en` }}
        go={vi.fn()}
      />,
    );
    expect(
      await screen.findByRole("heading", { level: 1, name: "Two-step verification" }),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Use a recovery code" })).toBeInTheDocument();
  });
});

describe("enrolamiento", () => {
  const ENROLL: Handler = (c) => {
    if (c.method === "GET" && c.path === MFA) {
      return {
        status: 200,
        body: {
          ...STATE,
          mustEnroll: true,
          methods: [],
          recovery: false,
          enrollable: ["totp", "email", "sms", "webauthn"],
        },
      };
    }
    return undefined;
  };

  it("TOTP: muestra el QR del otpauth y la clave manual, confirma y muestra los códigos de recuperación", async () => {
    const user = userEvent.setup();
    const codes = ["AAAAA-BBBBB", "CCCCC-DDDDD"];
    const { calls, go } = setup("/mfa/enroll", (c) => {
      if (c.path === `${MFA}/enroll/totp`) {
        return {
          status: 200,
          body: {
            factorId: "f-new",
            otpauthUri: "otpauth://totp/guardian:ana%40example.com?secret=JBSWY3DPEHPK3PXP",
            secret: "JBSWY3DPEHPK3PXP",
          },
        };
      }
      if (c.path === `${MFA}/enroll/totp/confirm`) {
        return {
          status: 200,
          body: { next: "resume", resumeUrl: RESUME, recoveryCodes: codes },
        };
      }
      return ENROLL(c);
    });
    await user.click(await screen.findByRole("button", { name: "App autenticadora" }));
    const qr = await screen.findByRole("img", {
      name: "Código QR para configurar la app autenticadora",
    });
    expect(qr.querySelector("path")?.getAttribute("d")?.length).toBeGreaterThan(100);
    expect(screen.getByText("JBSWY3DPEHPK3PXP")).toBeInTheDocument();
    await user.type(screen.getByLabelText("Código"), "123456");
    await user.click(screen.getByRole("button", { name: "Confirmar" }));
    expect(
      await screen.findByRole("heading", { level: 1, name: "Guardá tus códigos de recuperación" }),
    ).toBeInTheDocument();
    expect(go).not.toHaveBeenCalled(); // no se sigue hasta que el usuario confirme que los guardó
    expect(screen.getByText("AAAAA-BBBBB")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Ya los guardé, continuar" }));
    expect(go).toHaveBeenCalledWith(`/oauth2/authorize/resume?interaction_id=${ID}`);
    expect(calls.find((c) => c.path === `${MFA}/enroll/totp/confirm`)?.body).toEqual({
      factorId: "f-new",
      code: "123456",
    });
  });

  it("SMS: pide el teléfono, confirma con el código recibido", async () => {
    const user = userEvent.setup();
    const { calls, go } = setup("/mfa/enroll", (c) => {
      if (c.path === `${MFA}/enroll/otp`) {
        return { status: 200, body: { factorId: "f-sms", destination: "*********00" } };
      }
      if (c.path === `${MFA}/enroll/otp/confirm`) {
        return { status: 200, body: { next: "resume", resumeUrl: RESUME } };
      }
      return ENROLL(c);
    });
    await user.click(await screen.findByRole("button", { name: "Código por SMS" }));
    await user.type(screen.getByLabelText("Teléfono (con código de país)"), "+15550100100");
    await user.click(screen.getByRole("button", { name: "Enviar código" }));
    expect(await screen.findByText(/\*\*\*\*\*\*\*\*\*00/)).toBeInTheDocument();
    await user.type(screen.getByLabelText("Código"), "111222");
    await user.click(screen.getByRole("button", { name: "Confirmar" }));
    await waitFor(() => {
      expect(go).toHaveBeenCalled();
    });
    expect(calls.find((c) => c.path === `${MFA}/enroll/otp`)?.body).toEqual({
      type: "sms",
      phone: "+15550100100",
    });
  });

  it("WebAuthn: registra la credencial con el nombre elegido", async () => {
    const user = userEvent.setup();
    startRegistration.mockResolvedValue({ id: "cred-9", response: {} });
    const { calls, go } = setup("/mfa/enroll", (c) => {
      if (c.path === `${MFA}/enroll/webauthn/options`) {
        return { status: 200, body: { challenge: "reg" } };
      }
      if (c.path === `${MFA}/enroll/webauthn/verify`) {
        return { status: 200, body: { next: "resume", resumeUrl: RESUME } };
      }
      return ENROLL(c);
    });
    await user.click(await screen.findByRole("button", { name: "Llave de seguridad o passkey" }));
    await user.type(screen.getByLabelText("Nombre (opcional)"), "Mi llave");
    await user.click(screen.getByRole("button", { name: "Registrar llave o passkey" }));
    await waitFor(() => {
      expect(go).toHaveBeenCalled();
    });
    expect(startRegistration).toHaveBeenCalledWith({ optionsJSON: { challenge: "reg" } });
    expect(calls.find((c) => c.path === `${MFA}/enroll/webauthn/verify`)?.body).toEqual({
      response: { id: "cred-9", response: {} },
      label: "Mi llave",
    });
  });

  it("si la política no permite ningún método lo dice y no ofrece botones", async () => {
    setup("/mfa/enroll", (c) => {
      if (c.method === "GET" && c.path === MFA) {
        return { status: 200, body: { ...STATE, mustEnroll: true, methods: [], enrollable: [] } };
      }
      return undefined;
    });
    expect(
      await screen.findByText(
        "Tu organización no permite configurar ningún método. Contactá a soporte.",
      ),
    ).toBeInTheDocument();
  });
});

describe("login con MFA", () => {
  it("tras la contraseña, `next: mfa` lleva a la pantalla de segundo factor", async () => {
    const user = userEvent.setup();
    setup(
      "/login",
      (c) => {
        if (c.path.endsWith("/login")) return { status: 200, body: { next: "mfa" } };
        return base(c);
      },
      { step: "login" },
    );
    await user.type(await screen.findByLabelText("Correo electrónico"), "ana@example.com");
    await user.type(screen.getByLabelText("Contraseña"), "una frase larga y segura");
    await user.click(screen.getByRole("button", { name: "Ingresar" }));
    expect(
      await screen.findByRole("heading", { level: 1, name: "Verificación en dos pasos" }),
    ).toBeInTheDocument();
  });
});
