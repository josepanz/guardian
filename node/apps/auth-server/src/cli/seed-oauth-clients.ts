// `oauthClients` del seed.json (oleada 20f): clientes OAuth genéricos de ejemplo para integrar rápido.
// Patrón: parseo puro (razones por nombre de campo, nunca valores) + aplicación idempotente dentro de la
// transacción del seed:
//  - cuatro formas cerradas (`kind`): `web` (confidencial con secreto, authorization_code + PKCE),
//    `spa` (público con PKCE y orígenes CORS), `native` (público, RFC 8252, propio de confianza) y
//    `m2m` (client_credentials con permisos de un recurso declarado en `resources`);
//  - la validación es la de la API de administración (`clientProblems`);
//  - SIN secretos en el archivo: el secreto de `web` y `m2m` viene de una variable (`secretEnv`) o de un
//    archivo montado (`secretFile`) y debe tener el formato de guardian (`gcs1_` + 43 caracteres: ver la
//    guía); si no está disponible el cliente se OMITE y su nombre sale en `skipped`;
//  - solo CREA: un cliente con el mismo `clientId` (incluso con borrado lógico) no se toca, y los
//    permisos de un M2M existente tampoco (un seed nunca amplía en silencio un cliente vivo).
import { isClientSecretFormat } from "@josepanz/guardian-core";
import type { Prisma } from "@prisma/client";
import type { RawEnv } from "../core/config";
import {
  clientProblems,
  GRANT_AUTHORIZATION_CODE,
  GRANT_CLIENT_CREDENTIALS,
  GRANT_REFRESH,
  type ClientDraft,
} from "../modules/admin/oauth-client-rules";
import { isValidResourceIdentifier } from "../modules/resources/resource-rules";
import { readSecret } from "./seed-federation";
import type { ResourceSeed } from "./seed-resources";

type Tx = Prisma.TransactionClient;
type Reader = (path: string) => string;

export const OAUTH_CLIENT_KINDS = ["web", "spa", "native", "m2m"] as const;
export type OAuthClientKind = (typeof OAUTH_CLIENT_KINDS)[number];

export interface OAuthClientSeed {
  readonly kind: OAuthClientKind;
  readonly clientId: string;
  readonly name: string;
  readonly redirectUris: readonly string[];
  readonly postLogoutRedirectUris: readonly string[];
  readonly allowedOrigins: readonly string[];
  readonly scopes: readonly string[];
  /** `m2m`: identificador de recurso -> claves de su catálogo que reciben los tokens del cliente. */
  readonly permissions: Readonly<Record<string, readonly string[]>>;
  /** `undefined` = sin secreto disponible (o el tipo no lo usa). */
  readonly secret: string | undefined;
  readonly needsSecret: boolean;
}

export interface OAuthClientSeedReport {
  readonly created: number;
  readonly unchanged: number;
  readonly permissionsGranted: number;
  /** `clientId` de los omitidos por no tener secreto disponible. */
  readonly skipped: readonly string[];
}

export interface OAuthClientSeedDeps {
  /** Hash del secreto con la master key vigente (`clientSecretHash` + versión activa). */
  readonly hashSecret: (secret: string) => { readonly hash: string; readonly version: number };
}

const MAX_CLIENTS = 20;
const CLIENT_ID = /^[a-z][a-z0-9_-]{2,62}$/;
/** `client_id` que el servidor ya usa: los generados (`cl_...`) y los de las UIs propias. */
const RESERVED_CLIENT_IDS = new Set(["guardian-console", "guardian-account"]);
const DEFAULT_TTLS = {
  accessTokenTtlSeconds: 600,
  refreshAbsoluteTtlSeconds: 2_592_000,
  refreshIdleTtlSeconds: 604_800,
} as const;

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

function strings(raw: unknown, at: string, problems: string[]): readonly string[] {
  if (raw === undefined) return [];
  if (!Array.isArray(raw) || !raw.every((x): x is string => typeof x === "string")) {
    problems.push(`${at}: debe ser una lista de textos`);
    return [];
  }
  return raw;
}

function parsePermissions(
  raw: unknown,
  resources: readonly ResourceSeed[],
  at: string,
  problems: string[],
): Readonly<Record<string, readonly string[]>> {
  if (!isRecord(raw) || Object.keys(raw).length === 0) {
    problems.push(`${at}.permissions: obligatorio en m2m (recurso -> claves)`);
    return {};
  }
  const out: Record<string, readonly string[]> = {};
  for (const [identifier, keys] of Object.entries(raw)) {
    const resource = resources.find((r) => r.identifier === identifier);
    if (!isValidResourceIdentifier(identifier) || resource === undefined) {
      problems.push(`${at}.permissions: el recurso debe estar declarado en resources`);
    } else if (
      !Array.isArray(keys) ||
      keys.length === 0 ||
      !keys.every((k) => typeof k === "string" && resource.permissions.some((p) => p.key === k))
    ) {
      problems.push(`${at}.permissions: solo claves del catálogo del recurso`);
    } else {
      out[identifier] = [...new Set(keys as string[])];
    }
  }
  return out;
}

/** Forma de cada tipo: lo que la API de administración exige para ese caso de uso. */
function draftOf(kind: OAuthClientKind, seed: OAuthClientSeed): ClientDraft {
  const base = {
    redirectUris: seed.redirectUris,
    postLogoutRedirectUris: seed.postLogoutRedirectUris,
    allowedOrigins: seed.allowedOrigins,
    scopes: seed.scopes,
    audiences: kind === "m2m" ? Object.keys(seed.permissions) : [],
    cookieSession: false,
    ...DEFAULT_TTLS,
  };
  switch (kind) {
    case "web":
      return {
        ...base,
        type: "confidential",
        tokenEndpointAuthMethod: "client_secret_basic",
        grantTypes: [GRANT_AUTHORIZATION_CODE, GRANT_REFRESH],
      };
    case "spa":
      return {
        ...base,
        type: "public",
        tokenEndpointAuthMethod: "none",
        grantTypes: [GRANT_AUTHORIZATION_CODE, GRANT_REFRESH],
      };
    case "native":
      return {
        ...base,
        type: "public",
        applicationType: "native",
        trustedFirstParty: true,
        requireConsent: false,
        tokenEndpointAuthMethod: "none",
        grantTypes: [GRANT_AUTHORIZATION_CODE, GRANT_REFRESH],
      };
    case "m2m":
      return {
        ...base,
        type: "confidential",
        tokenEndpointAuthMethod: "client_secret_basic",
        grantTypes: [GRANT_CLIENT_CREDENTIALS],
      };
  }
}

export function parseOAuthClients(
  raw: unknown,
  env: RawEnv,
  read: Reader,
  resources: readonly ResourceSeed[],
  production: boolean,
  problems: string[],
): readonly OAuthClientSeed[] {
  if (raw === undefined) return [];
  if (!Array.isArray(raw) || raw.length > MAX_CLIENTS) {
    problems.push(`oauthClients: debe ser una lista de hasta ${String(MAX_CLIENTS)} clientes`);
    return [];
  }
  const out: OAuthClientSeed[] = [];
  const seen = new Set<string>();
  (raw as unknown[]).forEach((item, i) => {
    const at = `oauthClients[${String(i)}]`;
    if (!isRecord(item)) {
      problems.push(`${at}: debe ser un objeto`);
      return;
    }
    const before = problems.length;
    const kind = item.kind;
    if (!OAUTH_CLIENT_KINDS.includes(kind as OAuthClientKind)) {
      problems.push(`${at}.kind: web, spa, native o m2m`);
      return;
    }
    const k = kind as OAuthClientKind;
    const clientId = item.clientId;
    if (
      typeof clientId !== "string" ||
      !CLIENT_ID.test(clientId) ||
      RESERVED_CLIENT_IDS.has(clientId)
    ) {
      problems.push(`${at}.clientId: inválido o reservado`);
    } else if (seen.has(clientId)) {
      problems.push(`${at}.clientId: repetido`);
    } else {
      seen.add(clientId);
    }
    const name = typeof item.name === "string" ? item.name.trim() : String(clientId);
    if (name === "" || name.length > 120) problems.push(`${at}.name: 1 a 120 caracteres`);
    const needsSecret = k === "web" || k === "m2m";
    if (!needsSecret && (item.secretEnv !== undefined || item.secretFile !== undefined)) {
      problems.push(`${at}: un cliente ${k} es público y no lleva secreto`);
    }
    const secret = needsSecret ? readSecret(item, env, read, at, problems) : undefined;
    if (secret !== undefined && !isClientSecretFormat(secret)) {
      problems.push(`${at}: el secreto no tiene el formato de guardian (gcs1_...)`);
    }
    let seed: OAuthClientSeed = {
      kind: k,
      clientId: typeof clientId === "string" ? clientId : "",
      name,
      redirectUris: strings(item.redirectUris, `${at}.redirectUris`, problems),
      postLogoutRedirectUris: strings(
        item.postLogoutRedirectUris,
        `${at}.postLogoutRedirectUris`,
        problems,
      ),
      allowedOrigins: strings(item.allowedOrigins, `${at}.allowedOrigins`, problems),
      scopes: strings(item.scopes, `${at}.scopes`, problems),
      permissions: k === "m2m" ? parsePermissions(item.permissions, resources, at, problems) : {},
      secret,
      needsSecret,
    };
    // `client_credentials` pide un scope y solo concede lo que el cliente declaró: un m2m sin `scopes`
    // respondía `invalid_scope` hasta que alguien le agregara uno a mano. Por defecto lleva como scopes
    // las claves de los permisos que se le asignan (los permisos efectivos siguen saliendo de la
    // asignación por recurso, no del scope).
    if (k === "m2m" && seed.scopes.length === 0) {
      seed = { ...seed, scopes: [...new Set(Object.values(seed.permissions).flat())] };
    }
    if (k !== "m2m" && item.permissions !== undefined) {
      problems.push(`${at}.permissions: solo en m2m`);
    }
    if (k === "m2m" && seed.redirectUris.length + seed.allowedOrigins.length > 0) {
      problems.push(`${at}: m2m no usa redirectUris ni allowedOrigins`);
    }
    if (k === "spa" && seed.allowedOrigins.length === 0) {
      problems.push(`${at}.allowedOrigins: obligatorio en spa`);
    }
    if (problems.length > before) return;
    for (const p of clientProblems(draftOf(k, seed), {
      isProduction: production,
      accessTokenMaxTtlSeconds: 900,
    })) {
      problems.push(`${at}.${p}`);
    }
    if (problems.length > before) return;
    out.push(seed);
  });
  return out;
}

export async function applyOAuthClients(
  tx: Tx,
  tenantId: string,
  seeds: readonly OAuthClientSeed[],
  deps: OAuthClientSeedDeps,
): Promise<OAuthClientSeedReport> {
  let created = 0;
  let unchanged = 0;
  let permissionsGranted = 0;
  const skipped: string[] = [];
  for (const seed of seeds) {
    const exists = await tx.client.findFirst({ where: { clientId: seed.clientId } });
    if (exists !== null) {
      unchanged += 1; // existe (incluso con borrado lógico): no se toca
      continue;
    }
    if (seed.needsSecret && seed.secret === undefined) {
      skipped.push(seed.clientId);
      continue;
    }
    const d = draftOf(seed.kind, seed);
    const row = await tx.client.create({
      data: {
        tenantId,
        clientId: seed.clientId,
        name: seed.name,
        type: d.type,
        applicationType: d.applicationType ?? "web",
        trustedFirstParty: d.trustedFirstParty ?? false,
        redirectUris: [...d.redirectUris],
        postLogoutRedirectUris: [...d.postLogoutRedirectUris],
        allowedOrigins: [...d.allowedOrigins],
        grantTypes: [...d.grantTypes],
        scopes: [...d.scopes],
        audiences: [...d.audiences],
        tokenEndpointAuthMethod: d.tokenEndpointAuthMethod,
        requireConsent: d.requireConsent ?? false,
        cookieSession: false,
      },
    });
    created += 1;
    if (seed.secret !== undefined) {
      const sealed = deps.hashSecret(seed.secret);
      await tx.clientSecret.create({
        data: {
          clientId: row.id,
          secretHash: sealed.hash,
          masterKeyVersion: sealed.version,
          hint: seed.secret.slice(-4),
          generation: 1,
        },
      });
    }
    for (const [identifier, keys] of Object.entries(seed.permissions)) {
      const resource = await tx.resourceServer.findFirst({
        where: { tenantId, identifier, deletedAt: null },
      });
      if (resource === null) continue; // un recurso borrado lógicamente no recibe asignaciones
      for (const key of keys) {
        const permission = await tx.resourcePermission.findFirst({
          where: { resourceId: resource.id, key, deletedAt: null },
        });
        if (permission === null) continue;
        await tx.clientResourcePermission.create({
          data: { tenantId, clientId: row.id, resourcePermissionId: permission.id },
        });
        permissionsGranted += 1;
      }
    }
  }
  return { created, unchanged, permissionsGranted, skipped };
}
