// Llamadas JSON a la API de administración con la sesión BFF de la página (cookies del contexto +
// CSRF + Origin), para preparar datos y para la pasada de permisos (no reemplaza a la UI: el
// recorrido sigue operando por pantalla; esto es solo para lo que la UI no expone o para verificar 401/403/404).
import type { Page } from "@playwright/test";
import { BASE } from "./helpers";

export interface ApiReply {
  readonly status: number;
  readonly body: unknown;
}

export async function apiCall(
  page: Page,
  method: "GET" | "POST" | "PATCH" | "PUT" | "DELETE",
  path: string,
  body?: unknown,
): Promise<ApiReply> {
  const headers: Record<string, string> = { origin: BASE, accept: "application/json" };
  if (method !== "GET") {
    const csrf = await page.request.get("/v1/session/csrf");
    if (csrf.ok()) {
      headers["x-csrf-token"] = ((await csrf.json()) as { csrfToken: string }).csrfToken;
    }
  }
  const res = await page.request.fetch(path, {
    method,
    headers,
    ...(body === undefined ? {} : { data: body }),
  });
  const parsed: unknown = await res.json().catch(() => null);
  return { status: res.status(), body: parsed };
}

/** Id público del tenant de la sesión (`GET /v1/me`). */
export async function myTenantId(page: Page): Promise<string> {
  const me = (await apiCall(page, "GET", "/v1/me")).body as { tenant: { id: string } };
  return me.tenant.id;
}
