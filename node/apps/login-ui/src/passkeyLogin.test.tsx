// Passkey como primer factor en la pantalla de login (jsdom): el botón solo aparece si el tenant lo
// habilita, hace la ceremonia WebAuthn del navegador (mockeada) y sigue el `next` del servidor.
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";
import { GuardianApi } from "./api/client";
import { fakeFetch, VIEW, type Handler } from "./test/fakeServer";

const startAuthentication = vi.fn<(o: unknown) => Promise<unknown>>();
vi.mock("@simplewebauthn/browser", () => ({
  browserSupportsWebAuthn: () => true,
  startAuthentication: (o: unknown) => startAuthentication(o),
  startRegistration: () => Promise.reject(new Error("no se usa")),
}));

const ID = "interaction-id-0123456789";
const RESUME = `http://localhost:3000/oauth2/authorize/resume?interaction_id=${ID}`;

function setup(passkeyLogin: boolean, handler: Handler) {
  const srv = fakeFetch((c) => {
    if (c.method === "GET" && c.path === `/v1/interactions/${ID}`) {
      return { status: 200, body: { ...VIEW, federation: [], passkeyLogin } };
    }
    if (c.path.startsWith("/v1/tenants/")) return { status: 404 };
    return handler(c);
  });
  const go = vi.fn<(url: string) => void>();
  render(
    <App
      api={new GuardianApi(srv.fetch)}
      initial={{ pathname: "/login", search: `?interaction_id=${ID}` }}
      go={go}
    />,
  );
  return { ...srv, go };
}

beforeEach(() => {
  startAuthentication.mockReset();
});

describe("login con passkey", () => {
  it("sin passkeyLogin del tenant no hay botón", async () => {
    setup(false, () => undefined);
    await screen.findByLabelText("Correo electrónico");
    expect(
      screen.queryByRole("button", { name: "Ingresar con una passkey" }),
    ).not.toBeInTheDocument();
  });

  it("ceremonia correcta: opciones -> aserción -> verify con CSRF -> sigue el resume del servidor", async () => {
    const user = userEvent.setup();
    startAuthentication.mockResolvedValue({ id: "cred-1", response: { signature: "x" } });
    const { calls, go } = setup(true, (c) => {
      if (c.path.endsWith("/passkey/options")) return { status: 200, body: { challenge: "ch" } };
      if (c.path.endsWith("/passkey/verify")) {
        return { status: 200, body: { next: "resume", resumeUrl: RESUME } };
      }
      return undefined;
    });
    await user.click(await screen.findByRole("button", { name: "Ingresar con una passkey" }));
    await waitFor(() => {
      expect(go).toHaveBeenCalledWith(`/oauth2/authorize/resume?interaction_id=${ID}`);
    });
    expect(startAuthentication).toHaveBeenCalledWith({ optionsJSON: { challenge: "ch" } });
    const verify = calls.find((c) => c.path.endsWith("/passkey/verify"));
    expect(verify?.body).toEqual({ response: { id: "cred-1", response: { signature: "x" } } });
    expect(verify?.headers["x-csrf-token"]).toBe("csrf-1");
  });

  it("si el siguiente paso es el consentimiento, navega dentro de la UI", async () => {
    const user = userEvent.setup();
    startAuthentication.mockResolvedValue({ id: "c", response: {} });
    setup(true, (c) => {
      if (c.path.endsWith("/passkey/options")) return { status: 200, body: { challenge: "ch" } };
      if (c.path.endsWith("/passkey/verify")) return { status: 200, body: { next: "consent" } };
      return undefined;
    });
    await user.click(await screen.findByRole("button", { name: "Ingresar con una passkey" }));
    await waitFor(() => {
      expect(window.location.pathname).toBe("/consent");
    });
  });

  it("ceremonia cancelada o rechazada por el servidor (401): mensaje genérico", async () => {
    const user = userEvent.setup();
    startAuthentication.mockRejectedValueOnce(new Error("NotAllowedError"));
    const { calls } = setup(true, (c) => {
      if (c.path.endsWith("/passkey/options")) return { status: 200, body: { challenge: "ch" } };
      if (c.path.endsWith("/passkey/verify")) return { status: 401 };
      return undefined;
    });
    await user.click(await screen.findByRole("button", { name: "Ingresar con una passkey" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "No se completó el ingreso con la passkey",
    );
    expect(calls.some((c) => c.path.endsWith("/passkey/verify"))).toBe(false);
    startAuthentication.mockResolvedValueOnce({ id: "c", response: {} });
    await user.click(screen.getByRole("button", { name: "Ingresar con una passkey" }));
    await waitFor(() => {
      expect(calls.some((c) => c.path.endsWith("/passkey/verify"))).toBe(true);
    });
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "No se completó el ingreso con la passkey",
    );
  });
});
