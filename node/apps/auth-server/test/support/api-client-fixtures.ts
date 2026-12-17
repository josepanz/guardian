// Fixtures de los e2e del API Client unificado (sin base ni Redis): un tenant con su administrador,
// los perfiles del seed, un consumer y helpers para dar de alta clientes POR LA API DE
// ADMINISTRACIÓN (así se ejercita el flujo real, incluido "el secreto se muestra una sola vez") y
// para llamar a la API como cliente en cada modo (Basic, x-api-key, Bearer M2M y GRS-1).
import {
  apiKeySigningKey,
  parseApiKey,
  signRequest,
  type GrsSignKey,
} from "@josepanz/guardian-core";
import request from "supertest";
import { CLIENT_PROFILE_SEEDS } from "../../prisma/seed-data";
import { seedAdminTenant, tokenFor, type AdminTenant, type Row } from "./admin-fixtures";
import type { TestApp } from "./app";
import { bodyOf, type JsonObject } from "./http";

export const HOST = "api.example.com";

type Verb = "get" | "post" | "put" | "patch" | "delete";

/** Cliente de la API de administración con el token VIGENTE (los tests mueven el reloj). */
function liveApi(t: TestApp, token: () => string) {
  const send = (method: Verb, path: string): request.Test =>
    request(t.app.getHttpServer())[method](path).set("Authorization", `Bearer ${token()}`);
  return {
    get: (path: string) => send("get", path),
    post: (path: string, body: Record<string, unknown> = {}) => send("post", path).send(body),
    put: (path: string, body: Record<string, unknown> = {}) => send("put", path).send(body),
    patch: (path: string, body: Record<string, unknown> = {}) => send("patch", path).send(body),
    delete: (path: string) => send("delete", path),
  };
}

export interface ApiWorld {
  readonly admin: ReturnType<typeof liveApi>;
  /** Emite un token de administración nuevo (llamar tras mover el reloj). */
  refresh(): Promise<void>;
  readonly adminTenant: AdminTenant;
  readonly base: string;
  readonly consumerId: string;
  readonly profiles: Readonly<Record<string, string>>;
}

export async function seedApiWorld(t: TestApp, slug = "acme"): Promise<ApiWorld> {
  const adminTenant = await seedAdminTenant(t, slug);
  let token = await tokenFor(t, adminTenant.admin, adminTenant.tenant);
  const admin = liveApi(t, () => token);
  const base = `/v1/admin/tenants/${adminTenant.tenant.publicId}`;
  const consumer = bodyOf(await admin.post(`${base}/consumers`, { name: "portal" }).expect(201));
  const profiles: Record<string, string> = {};
  for (const p of CLIENT_PROFILE_SEEDS) {
    const res = await admin
      .post(`${base}/client-profiles`, {
        name: p.name,
        description: p.description,
        allowedAuthModes: [...p.allowedAuthModes],
        allowedTokenAuthMethods: [...p.allowedTokenAuthMethods],
        defaultScopes: [...p.defaultScopes],
        requireIp: p.requireIp,
        ...(p.rateLimitPerMinute === null ? {} : { rateLimitPerMinute: p.rateLimitPerMinute }),
        ...(p.burst === null ? {} : { burst: p.burst }),
        requireExpiry: p.requireExpiry,
        ...(p.maxExpiryDays === null ? {} : { maxExpiryDays: p.maxExpiryDays }),
      })
      .expect(201);
    profiles[p.name] = String(bodyOf(res).id);
  }
  return {
    admin,
    refresh: async () => {
      token = await tokenFor(t, adminTenant.admin, adminTenant.tenant);
    },
    adminTenant,
    base,
    consumerId: String(consumer.id),
    profiles,
  };
}

export interface CreatedClient {
  readonly id: string;
  readonly clientId: string;
  readonly secret: string | undefined;
  readonly apiKey: string | undefined;
  readonly kid: string | undefined;
  readonly body: JsonObject;
}

/** Alta por la API de administración; devuelve lo que se muestra UNA sola vez. */
export async function createClient(
  w: ApiWorld,
  body: Record<string, unknown>,
  expected = 201,
): Promise<CreatedClient> {
  const res = await w.admin
    .post(`${w.base}/api-clients`, { name: "cliente", consumerId: w.consumerId, ...body })
    .expect(expected);
  const out = bodyOf(res);
  if (expected !== 201)
    return {
      id: "",
      clientId: "",
      secret: undefined,
      apiKey: undefined,
      kid: undefined,
      body: out,
    };
  const client = bodyOf({ body: out.client });
  const creds = bodyOf({ body: out.credentials });
  const issuedSecret = creds.secret === undefined ? undefined : bodyOf({ body: creds.secret });
  const secret = typeof issuedSecret?.secret === "string" ? issuedSecret.secret : undefined;
  const apiKey = creds.apiKey === undefined ? undefined : bodyOf({ body: creds.apiKey });
  return {
    id: String(client.id),
    clientId: String(client.clientId),
    secret,
    apiKey: apiKey === undefined ? undefined : String(apiKey.key),
    kid: apiKey === undefined ? undefined : String(apiKey.kid),
    body: out,
  };
}

export const basicAuth = (id: string, secret: string): string =>
  `Basic ${Buffer.from(`${id}:${secret}`).toString("base64")}`;

export interface Caller {
  readonly headers?: Readonly<Record<string, string>>;
  /** `X-Forwarded-For` (solo se respeta si el proxy es de confianza). */
  readonly ip?: string;
}

/** Llama a la API como cliente (supertest sin red real). */
export function call(
  t: TestApp,
  method: "get" | "post",
  path: string,
  who: Caller,
  body?: string,
): request.Test {
  let req = request(t.app.getHttpServer())[method](path);
  for (const [k, v] of Object.entries(who.headers ?? {})) req = req.set(k, v);
  if (who.ip !== undefined) req = req.set("X-Forwarded-For", who.ip);
  return body === undefined ? req : req.set("Content-Type", "application/json").send(body);
}

export const whoami = (t: TestApp, who: Caller): request.Test =>
  call(t, "get", "/v1/client/whoami", who);

/** Clave HMAC de GRS-1 de una API key GAK-1 (el cliente solo conoce el secreto). */
export function hmacKeyOf(apiKey: string): GrsSignKey {
  return { alg: "hmac", key: apiKeySigningKey(parseApiKey(apiKey).secret) };
}

export interface GrsCall {
  readonly kid: string;
  readonly key: GrsSignKey;
  readonly method?: "GET" | "POST";
  readonly target: string;
  readonly body?: string;
  readonly ts?: number;
  readonly host?: string;
}

/** Cabeceras firmadas con GRS-1: `host` y `content-type` entran a la firma. */
export function grsHeaders(t: TestApp, c: GrsCall): Record<string, string> {
  const host = c.host ?? HOST;
  const signed = signRequest({
    kid: c.kid,
    key: c.key,
    request: {
      method: c.method ?? "GET",
      target: c.target,
      headers: [
        ["host", host],
        ["content-type", "application/json"],
      ],
      body: Buffer.from(c.body ?? "", "utf8"),
    },
    signedHeaders: ["host", "content-type"],
    ts: c.ts ?? t.clock.nowSeconds(),
  });
  return { Authorization: signed.authorization, Host: host, "Content-Type": "application/json" };
}

export function signedCall(t: TestApp, c: GrsCall, ip?: string): request.Test {
  const method = (c.method ?? "GET") === "GET" ? "get" : "post";
  const who: Caller =
    ip === undefined ? { headers: grsHeaders(t, c) } : { headers: grsHeaders(t, c), ip };
  return call(t, method, c.target, who, c.body);
}

/** Token M2M por el token endpoint (client_credentials con `client_secret_basic`). */
export async function m2mToken(t: TestApp, clientId: string, secret: string): Promise<string> {
  const res = await request(t.app.getHttpServer())
    .post("/oauth2/token")
    .set("Authorization", basicAuth(encodeURIComponent(clientId), encodeURIComponent(secret)))
    .type("form")
    .send({ grant_type: "client_credentials" })
    .expect(200);
  return String(bodyOf(res).access_token);
}

export type { Row };
