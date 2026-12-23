// Pantallas de administración restantes (14f): clientes OAuth, emisores de confianza, webhooks, claves de
// firma, mantenimiento, política de doble control y reglas de mapeo. Se ejercita el mismo código de
// producción con un fetch falso; se verifica el cuerpo exacto de cada llamada, que los secretos se
// muestren UNA vez y se descarten, el ciclo de vida (restaurar) y que cada ruta tenga su screenId.
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { mount, page, type Reply } from "./test/harness";

const T = "/v1/admin/tenants/t-demo";
const DEL = "2026-02-01T00:00:00Z";

beforeEach(() => {
  Object.defineProperty(navigator, "clipboard", {
    value: { writeText: vi.fn(() => Promise.resolve()) },
    configurable: true,
  });
});

const client = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
  id: "c-1",
  clientId: "cl_abc",
  name: "Servicio",
  type: "confidential",
  status: "active",
  deletedAt: null,
  redirectUris: [],
  postLogoutRedirectUris: [],
  allowedOrigins: [],
  grantTypes: ["client_credentials"],
  scopes: ["reports:read"],
  audiences: ["https://api.example.com"],
  tokenEndpointAuthMethod: "client_secret_basic",
  secrets: [{ generation: 1, hint: "wxyz", status: "active", graceUntil: null }],
  jwks: [],
  ...over,
});

describe("clientes OAuth", () => {
  it("crea un cliente público: cuerpo exacto, sin secreto en pantalla", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/oauth-clients", (c) => {
      if (c.method === "GET") return page([]);
      return { status: 201, body: client({ type: "public", secrets: [] }) };
    });
    await user.type(await screen.findByLabelText("Nombre del cliente"), "SPA");
    await user.selectOptions(screen.getByLabelText("Tipo de cliente"), "public");
    await user.type(
      screen.getByLabelText("Redirect URIs (una por línea)"),
      "https://app.example.com/cb{enter}https://app.example.com/cb2",
    );
    await user.type(screen.getByLabelText("Scopes (separados por espacio)"), "openid profile");
    await user.click(screen.getByRole("button", { name: "Crear cliente" }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === "POST")?.path).toBe(`${T}/clients`);
    });
    expect(calls.find((c) => c.method === "POST")?.body).toEqual({
      name: "SPA",
      type: "public",
      tokenEndpointAuthMethod: "none",
      grantTypes: ["authorization_code"],
      redirectUris: ["https://app.example.com/cb", "https://app.example.com/cb2"],
      postLogoutRedirectUris: [],
      allowedOrigins: [],
      scopes: ["openid", "profile"],
      audiences: [],
      requireConsent: false,
      dpopRequired: false,
      cookieSession: false,
    });
    expect(screen.queryByTestId("secret-value")).not.toBeInTheDocument();
  });

  it("MFA del cliente: opcional por defecto (no se manda), obligatoria solo si se marca, y se quita con null", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/oauth-clients", (c) => {
      if (c.method === "GET")
        return page([client({ mfa: { mode: "required", allowedFactors: ["totp"] } })]);
      return { status: 200, body: client({ mfa: null }) };
    });
    expect(await screen.findByText("Obligatorio (totp)")).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Credenciales de Servicio" }));
    const panel = (await screen.findByRole("heading", { name: "MFA de Servicio" })).closest(
      "section",
    );
    if (!(panel instanceof HTMLElement)) throw new Error("falta la sección MFA del cliente");
    const scope = within(panel);
    expect(scope.getByLabelText<HTMLSelectElement>("MFA de este cliente").value).toBe("required");
    expect(scope.getByLabelText<HTMLInputElement>("Aplicación TOTP").checked).toBe(true);
    await user.selectOptions(scope.getByLabelText("MFA de este cliente"), "");
    await user.click(scope.getByRole("button", { name: "Guardar MFA" }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === "PATCH")?.body).toEqual({ mfa: null });
    });
    expect(calls.find((c) => c.method === "PATCH")?.path).toBe(`${T}/clients/c-1`);
  });

  it("el secreto del alta se muestra UNA vez y desaparece al descartarlo", async () => {
    const user = userEvent.setup();
    mount("/oauth-clients", (c) =>
      c.method === "GET"
        ? page([])
        : { status: 201, body: { ...client(), secret: "gcs1_SECRETO-UNICO" } },
    );
    await user.type(await screen.findByLabelText("Nombre del cliente"), "Servicio");
    await user.selectOptions(screen.getByLabelText("Tipo de cliente"), "confidential");
    await user.selectOptions(
      screen.getByLabelText("Autenticación en el token endpoint"),
      "client_secret_basic",
    );
    await user.click(screen.getByRole("button", { name: "Crear cliente" }));
    const shown = await screen.findByRole("region", { name: "Secreto del cliente" });
    expect(within(shown).getByTestId("secret-value")).toHaveTextContent("gcs1_SECRETO-UNICO");
    await user.click(within(shown).getByRole("button", { name: "Ya lo guardé" }));
    expect(screen.queryByText("gcs1_SECRETO-UNICO")).not.toBeInTheDocument();
  });

  it("rota el secreto con gracia, lo muestra una vez y la tabla solo tiene la pista", async () => {
    const user = userEvent.setup();
    const rotated = client({
      secrets: [
        { generation: 2, hint: "ABCD", status: "active", graceUntil: null },
        { generation: 1, hint: "wxyz", status: "active", graceUntil: DEL },
      ],
    });
    const { calls } = mount("/oauth-clients", (c) => {
      if (c.path === `${T}/clients/c-1/secret`)
        return { status: 200, body: { ...rotated, secret: "gcs1_NUEVO" } };
      return c.method === "GET" ? page([client()]) : undefined;
    });
    await user.click(await screen.findByRole("button", { name: "Credenciales de Servicio" }));
    expect(screen.getByText("…wxyz")).toBeInTheDocument();
    await user.clear(screen.getByLabelText(/Gracia del secreto anterior/));
    await user.type(screen.getByLabelText(/Gracia del secreto anterior/), "3600");
    await user.click(screen.getByRole("button", { name: "Rotar secreto" }));
    const shown = await screen.findByRole("region", { name: "Secreto nuevo" });
    expect(within(shown).getByTestId("secret-value")).toHaveTextContent("gcs1_NUEVO");
    expect(calls.find((c) => c.path.endsWith("/secret"))?.body).toEqual({ graceSeconds: 3600 });
    expect(await screen.findByText("…ABCD")).toBeInTheDocument();
  });

  it("private_key_jwt: agrega una clave pública y retira otra", async () => {
    const user = userEvent.setup();
    const withKey = client({
      tokenEndpointAuthMethod: "private_key_jwt",
      secrets: [],
      jwks: [{ kid: "k-1", alg: "ES256", status: "active", expiresAt: null }],
    });
    const { calls } = mount("/oauth-clients", (c) => {
      if (c.path === `${T}/clients/c-1/jwks`)
        return { status: 201, body: { ...withKey, kid: "k-2" } };
      if (c.path.endsWith("/jwks/k-1/retire")) return { status: 200, body: withKey };
      return c.method === "GET" ? page([withKey]) : undefined;
    });
    await user.click(await screen.findByRole("button", { name: "Credenciales de Servicio" }));
    await user.type(screen.getByLabelText("Nueva clave pública (JWK)"), '{{"kty":"EC"}');
    await user.click(screen.getByRole("button", { name: "Agregar clave" }));
    await waitFor(() => {
      expect(calls.find((c) => c.path === `${T}/clients/c-1/jwks`)?.body).toEqual({
        publicJwk: { kty: "EC" },
      });
    });
    await user.click(screen.getByRole("button", { name: "Retirar clave k-1" }));
    await user.click(screen.getByRole("button", { name: "Confirmar" }));
    await waitFor(() => {
      expect(calls.some((c) => c.path === `${T}/clients/c-1/jwks/k-1/retire`)).toBe(true);
    });
  });

  it("incluir eliminados y restaurar (vuelve suspendido); un JSON roto en la JWK no llama a la API", async () => {
    const user = userEvent.setup();
    const dead = client({ id: "c-2", name: "Viejo", status: "revoked", deletedAt: DEL });
    const { calls } = mount("/oauth-clients", (c) => {
      if (c.method === "GET") {
        return c.path.includes("includeDeleted=true") ? page([client(), dead]) : page([client()]);
      }
      return c.path.endsWith("/restore") ? { status: 200, body: client({ id: "c-2" }) } : undefined;
    });
    await screen.findByText("Servicio");
    expect(screen.queryByText("Viejo")).not.toBeInTheDocument();
    await user.click(screen.getByLabelText("Incluir eliminados"));
    await user.click(await screen.findByRole("button", { name: "Restaurar Viejo" }));
    await waitFor(() => {
      expect(calls.some((c) => c.method === "POST" && c.path === `${T}/clients/c-2/restore`)).toBe(
        true,
      );
    });
    await user.type(screen.getByLabelText("Nombre del cliente"), "X");
    await user.type(
      screen.getByLabelText("Clave pública inicial (JWK, solo private_key_jwt)"),
      "{{no es json",
    );
    await user.click(screen.getByRole("button", { name: "Crear cliente" }));
    await screen.findByRole("alert");
    expect(calls.filter((c) => c.method === "POST" && c.path === `${T}/clients`)).toHaveLength(0);
  });

  it("estado y borrado llaman a la API con los verbos correctos", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/oauth-clients", (c) =>
      c.method === "GET" ? page([client()]) : { status: 204 },
    );
    await user.click(await screen.findByRole("button", { name: "Inactivar Servicio" }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === "PATCH")).toMatchObject({
        path: `${T}/clients/c-1/status`,
        body: { status: "suspended" },
      });
    });
    await user.click(screen.getByRole("button", { name: "Eliminar cliente Servicio" }));
    await user.click(screen.getByRole("button", { name: "Confirmar" }));
    await waitFor(() => {
      expect(calls.some((c) => c.method === "DELETE" && c.path === `${T}/clients/c-1`)).toBe(true);
    });
  });
});

describe("emisores de confianza", () => {
  const issuer = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
    id: "i-1",
    issuer: "https://idp.example.com",
    status: "active",
    deletedAt: null,
    jwks: { keys: [{ kid: "a" }, { kid: "b" }] },
    allowedAlgs: ["ES256"],
    allowedAudiences: ["https://api.example.com"],
    allowedClientIds: ["cl_abc"],
    subjectClaim: "sub",
    identitySourceId: null,
    ...over,
  });

  it("lista con cantidad de claves y crea un emisor con el cuerpo exacto", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/trusted-issuers", (c) =>
      c.method === "GET" ? page([issuer()]) : { status: 201, body: issuer() },
    );
    const row = (await screen.findByText("https://idp.example.com")).closest("tr");
    expect(within(row as HTMLElement).getByText("2")).toBeInTheDocument();
    await user.type(screen.getByLabelText("Emisor (iss)"), "https://nuevo.example.com");
    await user.type(screen.getByLabelText(/JWKS \(JSON/), '{{"keys":[[]}');
    await user.type(screen.getByLabelText(/Audiencias aceptadas/), "https://api.example.com");
    await user.click(screen.getByRole("button", { name: "Registrar emisor" }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === "POST")?.body).toEqual({
        issuer: "https://nuevo.example.com",
        jwks: { keys: [] },
        allowedAlgs: ["ES256"],
        allowedAudiences: ["https://api.example.com"],
        allowedClientIds: [],
        subjectClaim: "sub",
      });
    });
  });

  it("editar manda solo lo completado (la JWKS vacía se conserva) y restaurar deja suspendido", async () => {
    const user = userEvent.setup();
    const dead = issuer({
      id: "i-2",
      issuer: "https://viejo.example.com",
      status: "revoked",
      deletedAt: DEL,
    });
    const { calls } = mount("/trusted-issuers", (c) => {
      if (c.method === "GET") return page([issuer(), dead]);
      return { status: 200, body: issuer() };
    });
    await user.click(await screen.findByRole("button", { name: "Editar https://idp.example.com" }));
    const editor = screen.getByRole("region", { name: "Editar https://idp.example.com" });
    await user.clear(within(editor).getByLabelText(/Audiencias aceptadas/));
    await user.type(
      within(editor).getByLabelText(/Audiencias aceptadas/),
      "https://otra.example.com",
    );
    await user.click(within(editor).getByRole("button", { name: "Guardar emisor" }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === "PATCH")).toMatchObject({
        path: `${T}/trusted-issuers/i-1`,
        body: {
          allowedAlgs: ["ES256"],
          allowedAudiences: ["https://otra.example.com"],
          allowedClientIds: ["cl_abc"],
          subjectClaim: "sub",
        },
      });
    });
    expect(calls.find((c) => c.method === "PATCH")?.body).not.toHaveProperty("jwks");
    await user.click(
      await screen.findByRole("button", { name: "Restaurar https://viejo.example.com" }),
    );
    await waitFor(() => {
      expect(calls.some((c) => c.path === `${T}/trusted-issuers/i-2/restore`)).toBe(true);
    });
  });
});

const CATALOG = {
  version: 1,
  events: [
    { type: "user.created", version: 1, fields: ["id"], pii: ["email"] },
    { type: "user.deleted", version: 1, fields: ["id"], pii: [] },
  ],
  wildcards: ["user.*"],
};

const delivery = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
  id: "d-1",
  eventId: "e-1",
  type: "user.created",
  status: "failed",
  attempts: 6,
  nextAttemptAt: null,
  lastAttemptAt: "2026-02-01T00:00:00Z",
  deliveredAt: null,
  lastStatus: 503,
  lastError: "RETRIES_EXHAUSTED",
  manual: false,
  createdAt: "2026-02-01T00:00:00Z",
  ...over,
});

describe("webhooks", () => {
  const hook = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
    id: "w-1",
    name: "Eventos",
    url: "https://hooks.example.com/in",
    events: ["user.created"],
    status: "active",
    deletedAt: null,
    secretGeneration: 1,
    lastStatus: 200,
    lastDeliveryAt: "2026-02-01T00:00:00Z",
    ...over,
  });

  it("alta: la clave de firma se muestra una vez (kid y clave) y se descarta", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/webhooks", (c) => {
      if (c.path === `${T}/webhooks/events`) return { status: 200, body: CATALOG };
      return c.method === "GET"
        ? page([])
        : {
            status: 201,
            body: { ...hook(), signingKey: { kid: "v1.wh_x", key: "CLAVE-HMAC", generation: 1 } },
          };
    });
    await user.type(await screen.findByLabelText("Nombre del webhook"), "Eventos");
    await user.type(screen.getByLabelText("URL del receptor"), "https://hooks.example.com/in");
    // selector del catálogo cerrado (casillas), no texto libre
    expect(screen.queryByLabelText(/uno por línea/)).not.toBeInTheDocument();
    await user.click(await screen.findByLabelText("Usuario creado (user.created)"));
    await user.click(screen.getByLabelText("Usuario eliminado (user.deleted)"));
    await user.click(screen.getByRole("button", { name: "Crear webhook" }));
    const shown = await screen.findByRole("region", { name: "Clave de firma del webhook" });
    expect(
      within(shown)
        .getAllByTestId("secret-value")
        .map((e) => e.textContent),
    ).toEqual(["v1.wh_x", "CLAVE-HMAC"]);
    expect(calls.find((c) => c.method === "POST")?.body).toEqual({
      name: "Eventos",
      url: "https://hooks.example.com/in",
      events: ["user.created", "user.deleted"],
    });
    await user.click(within(shown).getByRole("button", { name: "Ya lo guardé" }));
    expect(screen.queryByText("CLAVE-HMAC")).not.toBeInTheDocument();
  });

  it("un 422 por la URL muestra la razón cerrada traducida, no el código crudo", async () => {
    const user = userEvent.setup();
    mount("/webhooks", (c) => {
      if (c.path === `${T}/webhooks/events`) return { status: 200, body: CATALOG };
      return c.method === "GET"
        ? page([])
        : { status: 422, body: { code: "WEBHOOK_INVALID", reasons: ["url.host"] } };
    });
    await user.type(await screen.findByLabelText("Nombre del webhook"), "Eventos");
    await user.type(screen.getByLabelText("URL del receptor"), "https://otro.example.org/in");
    await user.click(await screen.findByLabelText("Usuario creado (user.created)"));
    await user.click(screen.getByRole("button", { name: "Crear webhook" }));
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("lista de destinos permitidos");
    expect(alert).not.toHaveTextContent("url.host");
  });

  it("rotar la clave pide confirmación y muestra la nueva; pausar y restaurar (con clave nueva)", async () => {
    const user = userEvent.setup();
    const dead = hook({ id: "w-2", name: "Viejo", status: "disabled", deletedAt: DEL });
    const { calls } = mount("/webhooks", (c) => {
      if (c.path === `${T}/webhooks/events`) return { status: 200, body: CATALOG };
      if (c.path.endsWith("/rotate-secret")) {
        return {
          status: 200,
          body: { ...hook(), signingKey: { kid: "v1.wh_x.g2", key: "CLAVE-2", generation: 2 } },
        };
      }
      if (c.path.endsWith("/restore")) {
        return {
          status: 200,
          body: { ...dead, signingKey: { kid: "v1.wh_y.g2", key: "CLAVE-R", generation: 2 } },
        };
      }
      return c.method === "GET" ? page([hook(), dead]) : { status: 200, body: hook() };
    });
    await user.click(await screen.findByRole("button", { name: "Rotar clave de Eventos" }));
    await user.click(screen.getByRole("button", { name: "Rotar" }));
    expect(await screen.findByText("CLAVE-2")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Ya lo guardé" }));
    await user.click(screen.getByRole("button", { name: "Pausar Eventos" }));
    await waitFor(() => {
      expect(
        calls.some(
          (c) => c.method === "PATCH" && (c.body as { status?: string }).status === "paused",
        ),
      ).toBe(true);
    });
    await user.click(await screen.findByRole("button", { name: "Restaurar Viejo" }));
    expect(await screen.findByText("CLAVE-R")).toBeInTheDocument();
  });
});

describe("webhooks: entregas, reentrega y prueba (18c)", () => {
  const hook = {
    id: "w-1",
    name: "Eventos",
    url: "https://hooks.example.com/in",
    events: ["user.*"],
    status: "active",
    deletedAt: null,
    secretGeneration: 1,
    lastStatus: null,
    lastDeliveryAt: null,
  };

  it("sin catálogo (servidor viejo) avisa y no deja texto libre", async () => {
    mount("/webhooks", (c) => {
      if (c.path === `${T}/webhooks/events`) return { status: 404 };
      return c.method === "GET" ? page([]) : undefined;
    });
    expect(
      await screen.findByText("No se pudo cargar el catálogo de eventos."),
    ).toBeInTheDocument();
  });

  it("enviar prueba llama a /test y avisa; reentregar y ver detalle desde el historial", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/webhooks", (c) => {
      if (c.path === `${T}/webhooks/events`) return { status: 200, body: CATALOG };
      if (c.path === `${T}/webhooks/w-1/test`)
        return { status: 202, body: delivery({ id: "d-t" }) };
      if (c.path === `${T}/webhooks/w-1/deliveries/d-1/redeliver`) {
        return { status: 202, body: delivery({ id: "d-2", status: "pending", manual: true }) };
      }
      if (c.path === `${T}/webhooks/w-1/deliveries/d-1`) {
        return {
          status: 200,
          body: {
            ...delivery(),
            payload: { id: "e-1", type: "user.created", data: { email: "<b>x</b>" } },
          },
        };
      }
      if (c.path.startsWith(`${T}/webhooks/w-1/deliveries`)) return page([delivery()]);
      return c.method === "GET" ? page([hook]) : undefined;
    });
    await user.click(await screen.findByRole("button", { name: "Enviar prueba a Eventos" }));
    expect(await screen.findByText(/Evento de prueba en cola/)).toBeInTheDocument();
    expect(calls.some((c) => c.method === "POST" && c.path === `${T}/webhooks/w-1/test`)).toBe(
      true,
    );

    await user.click(screen.getByRole("button", { name: "Ver entregas de Eventos" }));
    const table = await screen.findByRole("table", { name: "Entregas de Eventos" });
    expect(within(table).getByText("Fallida (dead-letter)")).toBeInTheDocument();
    expect(within(table).getByText("HTTP 503 · reintentos agotados")).toBeInTheDocument();

    await user.selectOptions(screen.getByLabelText("Estado"), "failed");
    await waitFor(() => {
      expect(calls.some((c) => c.path.includes("deliveries?status=failed"))).toBe(true);
    });

    await user.click(within(table).getByRole("button", { name: "Reentregar user.created" }));
    await waitFor(() => {
      expect(
        calls.some(
          (c) => c.method === "POST" && c.path === `${T}/webhooks/w-1/deliveries/d-1/redeliver`,
        ),
      ).toBe(true);
    });
    expect(await screen.findByText(/Reentrega en cola/)).toBeInTheDocument();

    await user.click(within(table).getByRole("button", { name: "Ver detalle de user.created" }));
    const detail = await screen.findByRole("region", { name: "Detalle de la entrega" });
    // el cuerpo del evento se muestra como TEXTO (no se interpreta HTML del servidor)
    expect(within(detail).getByText(/<b>x<\/b>/)).toBeInTheDocument();
    expect(detail.querySelector("b")).toBeNull();
  });

  it("sin permiso de actualizar no hay prueba ni reentrega, pero sí historial", async () => {
    const user = userEvent.setup();
    mount(
      "/webhooks",
      (c) => {
        if (c.path === `${T}/webhooks/events`) return { status: 200, body: CATALOG };
        if (c.path.startsWith(`${T}/webhooks/w-1/deliveries`)) return page([delivery()]);
        return c.method === "GET" ? page([hook]) : undefined;
      },
      { permissions: ["webhooks:read"] },
    );
    await user.click(await screen.findByRole("button", { name: "Ver entregas de Eventos" }));
    await screen.findByRole("table", { name: "Entregas de Eventos" });
    expect(screen.queryByRole("button", { name: /Enviar prueba/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Reentregar/ })).not.toBeInTheDocument();
  });
});

describe("claves de firma", () => {
  const keys = [
    {
      kid: "k-act",
      alg: "ES256",
      state: "active",
      activatedAt: "2026-01-01T00:00:00Z",
      retiredAt: null,
      verifyUntil: null,
      published: true,
    },
    {
      kid: "k-pen",
      alg: "ES256",
      state: "pending",
      activatedAt: "2026-02-01T00:00:00Z",
      retiredAt: null,
      verifyUntil: null,
      published: true,
    },
    {
      kid: "k-old",
      alg: "ES256",
      state: "retired",
      activatedAt: "2025-01-01T00:00:00Z",
      retiredAt: "2026-01-01T00:00:00Z",
      verifyUntil: "2026-03-01T00:00:00Z",
      published: false,
    },
  ];

  it("lista estados, ofrece retirar solo pendientes/retiradas publicadas y rota con confirmación", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/signing-keys", (c) =>
      c.method === "GET" ? { status: 200, body: { items: keys } } : { status: 202, body: keys[1] },
    );
    await screen.findByText("k-act");
    expect(screen.getByText("activa")).toBeInTheDocument();
    expect(screen.getByText("pendiente")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Retirar clave k-act" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Retirar clave k-old" })).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Retirar clave k-pen" }));
    await user.click(screen.getByRole("button", { name: "Confirmar" }));
    await waitFor(() => {
      expect(
        calls.some((c) => c.method === "POST" && c.path === "/v1/admin/signing-keys/k-pen/retire"),
      ).toBe(true);
    });
    await user.click(screen.getByRole("button", { name: "Rotar clave de firma" }));
    await user.click(screen.getByRole("button", { name: "Rotar ahora" }));
    await waitFor(() => {
      expect(
        calls.some((c) => c.method === "POST" && c.path === "/v1/admin/signing-keys/rotate"),
      ).toBe(true);
    });
    // nunca se muestra material privado
    expect(document.body.textContent).not.toMatch(/gkb1|privateKey/);
  });

  it("rota la clave post-cuántica (familia pq) por separado de la clásica", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/signing-keys", (c) =>
      c.method === "GET" ? { status: 200, body: { items: keys } } : { status: 202, body: keys[1] },
    );
    await screen.findByText("k-act");
    await user.click(screen.getByRole("button", { name: "Rotar clave post-cuántica (ML-DSA-65)" }));
    await user.click(screen.getByRole("button", { name: "Rotar clave PQ ahora" }));
    await waitFor(() => {
      expect(
        calls.some(
          (c) =>
            c.method === "POST" &&
            c.path === "/v1/admin/signing-keys/rotate" &&
            JSON.stringify(c.body) === '{"family":"pq"}',
        ),
      ).toBe(true);
    });
  });

  it("sin signing-keys:rotate ni retire no hay botones de acción", async () => {
    mount("/signing-keys", () => ({ status: 200, body: { items: keys } }), {
      permissions: ["signing-keys:read"],
    });
    await screen.findByText("k-act");
    expect(screen.queryByRole("button", { name: /Rotar|Retirar/ })).not.toBeInTheDocument();
  });
});

describe("mantenimiento", () => {
  it("purga bajo demanda: confirma, llama a la API y muestra solo conteos", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/maintenance", () => ({
      status: 200,
      body: { purged: true, counts: { jtiRecord: 3, userToken: 0 } },
    }));
    await user.click(await screen.findByRole("button", { name: "Purgar ahora" }));
    await user.click(screen.getByRole("button", { name: "Purgar" }));
    expect(await screen.findByRole("status")).toHaveTextContent("Purga ejecutada.");
    expect(calls.find((c) => c.method === "POST")?.path).toBe("/v1/admin/maintenance/purge");
    const row = screen.getByText("jtiRecord").closest("tr");
    expect(row).toHaveTextContent("3");
  });

  it("si otro proceso ya purga, lo dice y no muestra tabla", async () => {
    const user = userEvent.setup();
    mount("/maintenance", () => ({ status: 200, body: { purged: false } }));
    await user.click(await screen.findByRole("button", { name: "Purgar ahora" }));
    await user.click(screen.getByRole("button", { name: "Purgar" }));
    expect(await screen.findByRole("status")).toHaveTextContent("Otro proceso");
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
  });
});

describe("política de doble control y reglas de mapeo", () => {
  const POLICY: Reply = {
    status: 200,
    body: {
      enabled: false,
      source: "environment",
      actions: ["tenant.create", "role.assign"],
      available: ["tenant.create", "role.assign", "permission.grant"],
      mandatory: ["master-key.rotate", "master-key.retire"],
    },
  };

  it("muestra el origen y las obligatorias, y guarda la política con el cuerpo exacto", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/approvals", (c) => {
      if (c.path === `${T}/maker-checker/policy`) return c.method === "PUT" ? POLICY : POLICY;
      return page([]);
    });
    expect(
      await screen.findByText(/Rotar la master key, Retirar la master key/),
    ).toBeInTheDocument();
    await user.click(screen.getByLabelText("Doble control activo"));
    await user.click(screen.getByLabelText("Asignar rol"));
    await user.click(screen.getByLabelText("Otorgar permiso"));
    await user.click(screen.getByRole("button", { name: "Guardar política" }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === "PUT")?.body).toEqual({
        enabled: true,
        actions: ["tenant.create", "permission.grant"],
      });
    });
    await user.click(screen.getByRole("button", { name: "Usar valores por defecto" }));
    await waitFor(() => {
      expect(calls.filter((c) => c.method === "PUT").at(-1)?.body).toEqual({});
    });
  });

  it("sin maker-checker:configure la política es de solo lectura", async () => {
    mount("/approvals", (c) => (c.path === `${T}/maker-checker/policy` ? POLICY : page([])), {
      permissions: ["maker-checker:read"],
    });
    expect(await screen.findByLabelText("Doble control activo")).toBeDisabled();
    expect(screen.queryByRole("button", { name: "Guardar política" })).not.toBeInTheDocument();
  });

  const source = {
    id: "s-1",
    kind: "remote_verifier",
    name: "externo",
    enabled: true,
    priority: 100,
    hasSecret: true,
    federatedMfaPolicy: "require_local_mfa",
    status: "active",
    deletedAt: null,
  };
  const rule = {
    id: "r-1",
    attribute: "groups",
    operator: "equals",
    pattern: "lectores",
    action: "assign_role",
    target: "role-1",
    claimValue: null,
    priority: 100,
    enabled: true,
    status: "active",
    deletedAt: null,
  };

  it("reglas de mapeo: lista, crea una de claim con su valor y restaura una borrada", async () => {
    const user = userEvent.setup();
    const dead = {
      ...rule,
      id: "r-2",
      attribute: "dept",
      enabled: false,
      status: "disabled",
      deletedAt: DEL,
    };
    const { calls } = mount("/sources", (c) => {
      if (c.path.includes("/map-rules")) {
        if (c.method === "GET") return page([rule, dead]);
        return c.path.endsWith("/restore")
          ? { status: 200, body: rule }
          : { status: 201, body: rule };
      }
      return c.method === "GET" ? page([source]) : undefined;
    });
    await user.click(await screen.findByRole("button", { name: "Reglas de mapeo de externo" }));
    expect(await screen.findAllByText("asigna el rol role-1")).toHaveLength(2);
    await user.type(screen.getByLabelText("Atributo de la fuente"), "groups");
    await user.type(screen.getByLabelText("Patrón"), "-ops");
    await user.selectOptions(screen.getByLabelText("Operador"), "suffix");
    await user.selectOptions(screen.getByLabelText("Efecto"), "add_claim");
    await user.type(screen.getByLabelText("Nombre del claim"), "dept");
    await user.type(screen.getByLabelText("Valor del claim"), "ops");
    await user.click(screen.getByRole("button", { name: "Crear regla" }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === "POST")?.body).toEqual({
        attribute: "groups",
        operator: "suffix",
        pattern: "-ops",
        action: "add_claim",
        target: "dept",
        claimValue: "ops",
      });
    });
    await user.click(await screen.findByRole("button", { name: "Restaurar regla dept" }));
    await waitFor(() => {
      expect(calls.some((c) => c.path.endsWith("/map-rules/r-2/restore"))).toBe(true);
    });
  });

  it("un 422 del servidor (claim reservado) se muestra con su razón cerrada, no con el valor", async () => {
    const user = userEvent.setup();
    mount("/sources", (c) => {
      if (c.path.includes("/map-rules")) {
        return c.method === "GET"
          ? page([])
          : { status: 422, body: { code: "MAP_RULE_INVALID", reasons: ["target.reserved"] } };
      }
      return c.method === "GET" ? page([source]) : undefined;
    });
    await user.click(await screen.findByRole("button", { name: "Reglas de mapeo de externo" }));
    await user.selectOptions(await screen.findByLabelText("Efecto"), "add_claim");
    await user.type(screen.getByLabelText("Atributo de la fuente"), "groups");
    await user.type(screen.getByLabelText("Patrón"), "x");
    await user.type(screen.getByLabelText("Nombre del claim"), "sub");
    await user.type(screen.getByLabelText("Valor del claim"), "pisado");
    await user.click(screen.getByRole("button", { name: "Crear regla" }));
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("target.reserved");
    expect(alert).not.toHaveTextContent("pisado");
  });
});

describe("pantallas nuevas", () => {
  it.each([
    ["/oauth-clients", "Clientes OAuth", "admin-oauth-clients"],
    ["/trusted-issuers", "Emisores de confianza", "admin-trusted-issuers"],
    ["/webhooks", "Webhooks", "admin-webhooks"],
    ["/signing-keys", "Claves de firma", "admin-signing-keys"],
    ["/maintenance", "Mantenimiento", "admin-maintenance"],
  ])("%s tiene su h1 y su data-gd-screen", async (path, title, screenId) => {
    mount(path, (c) =>
      path === "/signing-keys"
        ? { status: 200, body: { items: [] } }
        : c.method === "GET"
          ? page([])
          : undefined,
    );
    const heading = await screen.findByRole("heading", { level: 1, name: title });
    expect(heading.closest("[data-gd-screen]")).toHaveAttribute("data-gd-screen", screenId);
  });

  it("el menú muestra cada una solo con su permiso", async () => {
    mount("/", () => undefined, { permissions: ["webhooks:read", "maintenance:purge"] });
    const nav = await screen.findByRole("navigation", { name: "Secciones" });
    expect(within(nav).getByRole("link", { name: "Webhooks" })).toBeInTheDocument();
    expect(within(nav).getByRole("link", { name: "Mantenimiento" })).toBeInTheDocument();
    expect(within(nav).queryByRole("link", { name: "Clientes OAuth" })).not.toBeInTheDocument();
    expect(within(nav).queryByRole("link", { name: "Claves de firma" })).not.toBeInTheDocument();
  });

  it("sin permiso la pantalla lo informa", async () => {
    mount("/signing-keys", () => undefined, { permissions: ["users:read"] });
    expect(await screen.findByText("No tenés permiso para ver esta pantalla.")).toBeInTheDocument();
  });
});
