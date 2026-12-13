// Pantalla `device` (device grant, RFC 8628): ingreso del código, errores genéricos, navegación a la
// interacción de login y los dos finales (aprobado y rechazado). jsdom + servidor falso.
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it } from "vitest";
import { App } from "./App";
import { GuardianApi } from "./api/client";
import { fakeFetch, VIEW, type Handler } from "./test/fakeServer";

const ID = "interaction-id-0123456789";

function setup(search: string, handler: Handler) {
  const srv = fakeFetch(handler);
  render(
    <App
      api={new GuardianApi(srv.fetch)}
      initial={{ pathname: "/device", search }}
      go={() => undefined}
    />,
  );
  return srv;
}

afterEach(() => {
  cleanup();
});

describe("pantalla device", () => {
  it("pide el código con un label real, lo precarga del enlace y marca la raíz con data-gd-screen", async () => {
    setup("?user_code=WDJB-MJHT", () => undefined);
    const input = await screen.findByLabelText("Código del dispositivo");
    expect(input).toHaveValue("WDJB-MJHT");
    expect(input).toHaveAttribute("autocomplete", "off");
    expect(document.querySelector('[data-gd-screen="device"]')).not.toBeNull();
  });

  it("código válido: POST sin CSRF a /v1/device/verify y navega a /login con el interaction_id", async () => {
    const user = userEvent.setup();
    const { calls } = setup("", (c) =>
      c.path === "/v1/device/verify" ? { status: 200, body: { interactionId: ID } } : undefined,
    );
    await user.type(await screen.findByLabelText("Código del dispositivo"), "wdjb mjht");
    await user.click(screen.getByRole("button", { name: "Continuar" }));
    await waitFor(() => {
      expect(window.location.pathname).toBe("/login");
    });
    expect(window.location.search).toBe(`?interaction_id=${ID}`);
    const post = calls.find((c) => c.path === "/v1/device/verify");
    expect(post?.method).toBe("POST");
    expect(post?.body).toEqual({ userCode: "wdjb mjht" });
    expect(post?.headers["x-csrf-token"]).toBeUndefined();
  });

  it.each([
    [404, /no es válido, venció o ya se usó/],
    [429, /Demasiados intentos/],
    [500, /No pudimos verificar/],
  ])("error %i: mensaje genérico, sin reflejar el código y sin navegar", async (status, text) => {
    const user = userEvent.setup();
    window.history.pushState(null, "", "/device");
    setup("", (c) => (c.path === "/v1/device/verify" ? { status } : undefined));
    await user.type(await screen.findByLabelText("Código del dispositivo"), "BCDF-GHJK");
    await user.click(screen.getByRole("button", { name: "Continuar" }));
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(text);
    expect(alert.textContent).not.toContain("BCDF");
    expect(window.location.pathname).toBe("/device");
  });

  it("final aprobado y final rechazado", async () => {
    setup("?result=approved&iss=http%3A%2F%2Flocalhost%3A3000", () => undefined);
    expect(await screen.findByRole("heading", { level: 1 })).toHaveTextContent(
      "Dispositivo conectado",
    );
    expect(screen.queryByLabelText("Código del dispositivo")).not.toBeInTheDocument();
    cleanup();
    setup("?error=access_denied", () => undefined);
    expect(await screen.findByRole("heading", { level: 1 })).toHaveTextContent(
      "Conexión rechazada",
    );
  });

  it("el consentimiento de un dispositivo lo aclara", async () => {
    render(
      <App
        api={
          new GuardianApi(
            fakeFetch((c) =>
              c.path === `/v1/interactions/${ID}`
                ? { status: 200, body: { ...VIEW, step: "consent", device: true } }
                : undefined,
            ).fetch,
          )
        }
        initial={{ pathname: "/consent", search: `?interaction_id=${ID}` }}
        go={() => undefined}
      />,
    );
    expect(await screen.findByText(/Estás por autorizar un dispositivo de Mi App/)).toBeVisible();
  });
});
