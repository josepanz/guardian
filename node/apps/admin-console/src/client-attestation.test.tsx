// Atestación de app del cliente nativo (20c): el formulario solo aparece para nativos de confianza,
// precarga la configuración, arma el cuerpo del PATCH y `null` apaga la atestación.
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { mount, page } from "./test/harness";

const T = "/v1/admin/tenants/t-demo";
const FP = "ab".repeat(32);

const client = (over: Record<string, unknown> = {}) => ({
  id: "c-1",
  clientId: "demo-native",
  name: "App móvil",
  type: "public",
  applicationType: "native",
  trustedFirstParty: true,
  status: "active",
  deletedAt: null,
  redirectUris: ["com.example.app:/cb"],
  grantTypes: ["authorization_code"],
  tokenEndpointAuthMethod: "none",
  ...over,
});

const handler = (item: Record<string, unknown>) => (c: { method: string; path: string }) => {
  if (c.path === `${T}/clients` && c.method === "GET") return page([item]);
  if (c.method === "PATCH") return { status: 200, body: item };
  return undefined;
};

describe("atestación de app del cliente nativo", () => {
  it("no se ofrece en clientes web ni en nativos sin confianza", async () => {
    const user = userEvent.setup();
    mount("/oauth-clients", handler(client({ applicationType: "web", trustedFirstParty: false })));
    await user.click(await screen.findByRole("button", { name: "Credenciales de App móvil" }));
    expect(screen.queryByText("Atestación de app de App móvil")).not.toBeInTheDocument();
  });

  it("precarga la configuración y envía el cuerpo con las huellas una por línea", async () => {
    const user = userEvent.setup();
    const { calls } = mount(
      "/oauth-clients",
      handler(
        client({
          attestation: {
            mode: "shadow",
            android: {
              packageName: "com.example.app",
              certSha256: [FP],
              requireDeviceIntegrity: "device",
              requirePlayRecognized: true,
            },
          },
        }),
      ),
    );
    await user.click(await screen.findByRole("button", { name: "Credenciales de App móvil" }));
    expect(await screen.findByText("Atestación de app de App móvil")).toBeInTheDocument();
    expect(screen.getByLabelText("Modo de atestación")).toHaveValue("shadow");
    expect(screen.getByLabelText("Package name de la app Android")).toHaveValue("com.example.app");
    await user.selectOptions(screen.getByLabelText("Modo de atestación"), "enforce");
    await user.selectOptions(screen.getByLabelText("Integridad mínima del dispositivo"), "strong");
    await user.type(screen.getByLabelText("Team ID de Apple"), "ABCDE12345");
    await user.type(screen.getByLabelText("Bundle ID de la app iOS"), "com.example.app");
    await user.click(screen.getByRole("button", { name: "Guardar atestación" }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === "PATCH")).toBeDefined();
    });
    expect(calls.find((c) => c.method === "PATCH")?.body).toEqual({
      attestation: {
        mode: "enforce",
        android: {
          packageName: "com.example.app",
          certSha256: [FP],
          requireDeviceIntegrity: "strong",
          requirePlayRecognized: true,
        },
        ios: { teamId: "ABCDE12345", bundleId: "com.example.app", environment: "production" },
      },
    });
    expect(await screen.findByText("Atestación de app guardada.")).toBeInTheDocument();
  });

  it("apagada y sin datos manda null (la quita)", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/oauth-clients", handler(client()));
    await user.click(await screen.findByRole("button", { name: "Credenciales de App móvil" }));
    expect(await screen.findByLabelText("Modo de atestación")).toHaveValue("off");
    await user.click(screen.getByRole("button", { name: "Guardar atestación" }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === "PATCH")?.body).toEqual({ attestation: null });
    });
  });
});
