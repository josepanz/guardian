// Edición de una fuente de federación de plantilla (20e): precarga la config no secreta, nunca muestra
// el secreto, rota la clave .p8 solo si se escribe una nueva y arma el PATCH sobre la config vigente
// (incluye `nativeClientIds` de la 20b).
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { editedConfig } from "./pages/SourcesPage";
import { mount, page, type Call } from "./test/harness";

const T = "/v1/admin/tenants/t-demo";
const presets = [
  {
    id: "apple",
    name: "Apple",
    outboundHosts: ["appleid.apple.com"],
    fields: [
      { key: "teamId", required: true, kind: "text" },
      { key: "keyId", required: true, kind: "text" },
      { key: "clientId", required: true, kind: "text" },
      { key: "secret", required: true, kind: "secret" },
      { key: "audiences", required: false, kind: "list" },
      { key: "nativeClientIds", required: false, kind: "list" },
      { key: "linkByVerifiedEmail", required: false, kind: "boolean" },
    ],
  },
] as const;
const config = {
  provider: "apple",
  issuer: "https://appleid.apple.com",
  teamId: "TEAM123456",
  keyId: "KEY1234567",
  clientId: "com.example.web",
  nativeClientIds: ["com.example.app"],
  linkByVerifiedEmail: false,
};
const apple = {
  id: "s-1",
  kind: "oidc_federation",
  name: "Apple",
  enabled: true,
  priority: 100,
  hasSecret: true,
  federatedMfaPolicy: "require_local_mfa",
  status: "active",
  deletedAt: null,
  config,
};
const handler = (c: Call) => {
  if (c.path.endsWith("/identity-sources/presets"))
    return { status: 200, body: { items: presets } };
  if (c.method === "PATCH") return { status: 200, body: apple };
  if (c.path.startsWith(`${T}/identity-sources`) && c.method === "GET") return page([apple]);
  return undefined;
};

describe("editedConfig", () => {
  const form = (entries: Record<string, string>): FormData => {
    const f = new FormData();
    for (const [k, v] of Object.entries(entries)) f.set(k, v);
    return f;
  };
  it("pisa solo los campos del formulario, vacío quita la clave y el secreto vacío no se manda", () => {
    const out = editedConfig(
      presets[0],
      config,
      form({
        "pf.teamId": " TEAM999999 ",
        "pf.keyId": "KEY1234567",
        "pf.clientId": "com.example.web",
        "pf.secret": "   ",
        "pf.audiences": "",
        "pf.nativeClientIds": "com.example.app, com.example.app2",
        "pf.linkByVerifiedEmail": "on",
      }),
    );
    expect(out.secret).toBeUndefined();
    expect(out.config).toEqual({
      provider: "apple",
      issuer: "https://appleid.apple.com",
      teamId: "TEAM999999",
      keyId: "KEY1234567",
      clientId: "com.example.web",
      nativeClientIds: ["com.example.app", "com.example.app2"],
      linkByVerifiedEmail: true,
    });
  });
});

describe("edición de una fuente de plantilla", () => {
  it("precarga la config, no muestra el secreto y manda la config completa con la clave nueva", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/sources", handler);
    await user.click(await screen.findByRole("button", { name: "Editar Apple" }));
    expect(await screen.findByLabelText("Team ID de Apple")).toHaveValue("TEAM123456");
    expect(screen.getByLabelText(/Client IDs de las apps móviles/)).toHaveValue("com.example.app");
    const key = screen.getByLabelText(/Clave privada \.p8/);
    expect(key).toHaveValue("");
    expect(screen.getByText(/conservar el secreto guardado/)).toBeInTheDocument();
    await user.clear(screen.getByLabelText(/Client IDs de las apps móviles/));
    await user.type(screen.getByLabelText(/Client IDs de las apps móviles/), "com.example.ios");
    await user.click(key);
    await user.paste("-----BEGIN PRIVATE KEY-----\nnueva\n-----END PRIVATE KEY-----");
    await user.click(screen.getByRole("button", { name: "Guardar fuente" }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === "PATCH")?.body).toEqual({
        enabled: true,
        federatedMfaPolicy: "require_local_mfa",
        config: { ...config, nativeClientIds: ["com.example.ios"] },
        secret: "-----BEGIN PRIVATE KEY-----\nnueva\n-----END PRIVATE KEY-----",
      });
    });
  });

  it("sin tocar el secreto, el PATCH no lo incluye (se conserva el guardado)", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/sources", handler);
    await user.click(await screen.findByRole("button", { name: "Editar Apple" }));
    await screen.findByLabelText("Team ID de Apple");
    await user.click(screen.getByRole("button", { name: "Guardar fuente" }));
    await waitFor(() => {
      const body = calls.find((c) => c.method === "PATCH")?.body as Record<string, unknown>;
      expect(body).not.toHaveProperty("secret");
      expect(body.config).toEqual(config);
    });
  });
});
