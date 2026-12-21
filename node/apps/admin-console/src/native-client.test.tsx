// Alta de un cliente nativo (RFC 8252): tipo de aplicación, validación en vivo de los redirects según
// el tipo y cuerpo enviado.
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { redirectProblem, redirectProblems } from "./pages/redirect-rules";
import { mount, page } from "./test/harness";

const T = "/v1/admin/tenants/t-demo";

describe("redirectProblem (espejo del servidor)", () => {
  it.each([
    ["web", "https://app.example.com/cb", undefined],
    ["web", "http://localhost:5173/cb", "web.scheme"], // sin saber el entorno: se asume producción
    ["web", "com.example.app:/cb", "web.scheme"],
    ["web", "https://*.example.com/cb", "malformed"],
    ["web", "https://app.example.com/cb#f", "fragment"],
    ["native", "com.example.app:/callback", undefined],
    ["native", "https://app.example.com/cb", undefined],
    ["native", "http://127.0.0.1:8080/cb", undefined],
    ["native", "http://[::1]/cb", undefined],
    ["native", "http://localhost:8080/cb", "loopback.localhost"],
    ["native", "http://127.0.0.1:99999/cb", "loopback.port"],
    ["native", "http://app.example.com/cb", "loopback.notIp"],
    ["native", "javascript:alert(1)", "scheme.denied"],
    ["native", "data:text/html,x", "scheme.denied"],
    ["native", "file:///etc/passwd", "scheme.denied"],
    ["native", "myapp:/cb", "scheme.noDomain"],
    ["native", "Com.Example.App:/cb", "scheme.uppercase"],
    ["native", "com.example.app:cb", "scheme.noPath"],
    ["native", "com.example.app://u:p@h/cb", "userinfo"],
    ["native", "com.example.app:/cb#f", "fragment"],
    ["native", "/relativa", "malformed"],
  ] as const)("%s %s -> %s", (kind, uri, expected) => {
    expect(redirectProblem(uri, kind)).toBe(expected);
  });

  it("numera las líneas con problema", () => {
    expect(redirectProblems(["com.example.app:/a", "myapp:/b", "javascript:x"], "native")).toEqual([
      { line: 2, problem: "scheme.noDomain" },
      { line: 3, problem: "scheme.denied" },
    ]);
  });
});

describe("formulario de cliente nativo", () => {
  it("valida en vivo según el tipo y envía applicationType nativo con consentimiento", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/oauth-clients", (c) => {
      if (c.method === "GET") return page([]);
      return { status: 201, body: {} };
    });
    await user.type(await screen.findByLabelText("Nombre del cliente"), "Móvil");
    const redirects = screen.getByLabelText("Redirect URIs (una por línea)");
    // Web: el esquema propio se rechaza en vivo y se sugiere elegir nativa.
    await user.type(redirects, "com.example.app:/cb");
    expect(await screen.findByText(/una app web usa https/)).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("Tipo de aplicación"), "native");
    expect(screen.queryByText(/una app web usa https/)).not.toBeInTheDocument();
    // Nativa: valida cada línea.
    await user.clear(redirects);
    await user.type(
      redirects,
      "com.example.app:/cb{enter}http://localhost:8080/cb{enter}myapp:/x{enter}http://127.0.0.1:9000/cb",
    );
    expect(await screen.findByText(/Línea 2: usá 127\.0\.0\.1/)).toBeInTheDocument();
    expect(
      screen.getByText(/Línea 3: el esquema propio debe ser un dominio inverso/),
    ).toBeInTheDocument();
    expect(screen.queryByText(/Línea 1:/)).not.toBeInTheDocument();
    expect(screen.queryByText(/Línea 4:/)).not.toBeInTheDocument();
    // El consentimiento queda tildado por defecto y aparece el cliente propio de confianza.
    expect(screen.getByLabelText("Pedir consentimiento")).toBeChecked();
    expect(screen.getByRole("checkbox", { name: /Cliente propio de confianza/ })).not.toBeChecked();
    await user.clear(redirects);
    await user.type(redirects, "com.example.app:/cb");
    await user.click(screen.getByRole("button", { name: "Crear cliente" }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === "POST")).toBeDefined();
    });
    expect(calls.find((c) => c.method === "POST")?.body).toMatchObject({
      name: "Móvil",
      type: "public",
      applicationType: "native",
      redirectUris: ["com.example.app:/cb"],
      requireConsent: true,
    });
    expect(calls.find((c) => c.method === "POST")?.body).not.toHaveProperty("trustedFirstParty");
  });

  it("un cliente web no manda applicationType; nativa fuerza cliente público", async () => {
    const user = userEvent.setup();
    mount("/oauth-clients", (c) => (c.method === "GET" ? page([]) : { status: 201, body: {} }));
    await screen.findByLabelText("Nombre del cliente");
    await user.selectOptions(screen.getByLabelText("Tipo de cliente"), "confidential");
    await user.selectOptions(screen.getByLabelText("Tipo de aplicación"), "native");
    expect(screen.getByLabelText("Tipo de cliente")).toHaveValue("public");
    expect(
      screen.queryByRole("checkbox", { name: /Cliente propio de confianza/ }),
    ).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("Tipo de aplicación"), "web");
    expect(
      screen.queryByRole("checkbox", { name: /Cliente propio de confianza/ }),
    ).not.toBeInTheDocument();
  });

  it("la tabla muestra el tipo de aplicación", async () => {
    mount("/oauth-clients", (c) =>
      c.path === `${T}/clients`
        ? page([
            {
              id: "c-9",
              clientId: "demo-native",
              name: "App",
              type: "public",
              applicationType: "native",
              status: "active",
              deletedAt: null,
              redirectUris: ["com.example.app:/cb"],
              grantTypes: ["authorization_code"],
              tokenEndpointAuthMethod: "none",
            },
          ])
        : undefined,
    );
    expect(await screen.findByText("native")).toBeInTheDocument();
  });
});
