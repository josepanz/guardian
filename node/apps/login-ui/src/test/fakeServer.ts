// Servidor falso para los tests de UI: un `fetch` que responde según la ruta y registra cada
// llamada (método, ruta, cabeceras). Se inyecta en `GuardianApi`, así los tests recorren el
// mismo código de producción (incluido el CSRF automático).
export interface Call {
  readonly method: string;
  readonly path: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: unknown;
}

export type Handler = (call: Call) => { status: number; body?: unknown } | undefined;

export function fakeFetch(handler: Handler): { fetch: typeof fetch; calls: Call[] } {
  const calls: Call[] = [];
  const impl = (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const headers: Record<string, string> = {};
    new Headers(init?.headers).forEach((v, k) => {
      headers[k.toLowerCase()] = v;
    });
    const raw = init?.body;
    const call: Call = {
      method: init?.method ?? "GET",
      path: typeof input === "string" ? input : input instanceof URL ? input.pathname : input.url,
      headers,
      body: typeof raw === "string" ? (JSON.parse(raw) as unknown) : undefined,
    };
    calls.push(call);
    const out = handler(call) ?? { status: 404 };
    return Promise.resolve(
      out.status === 204
        ? new Response(null, { status: 204 })
        : new Response(JSON.stringify(out.body ?? {}), {
            status: out.status,
            headers: { "Content-Type": "application/json" },
          }),
    );
  };
  return { fetch: impl, calls };
}

export const VIEW = {
  step: "login",
  tenant: { slug: "demo", name: "Demo" },
  client: { name: "Mi App" },
  scopes: ["openid", "email", "custom:read"],
  csrfToken: "csrf-1",
  registrationEnabled: true,
} as const;
