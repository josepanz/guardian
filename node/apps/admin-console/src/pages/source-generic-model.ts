// Formulario genérico de las fuentes SIN plantilla (20f): OIDC genérico, LDAP y verificador remoto.
// Los campos son los que valida `configProblems` del servidor (admin-sources.service) y los que lee cada
// conector; cualquier otra clave de la config vigente (p. ej. `jwks`, `claimMapping`) se conserva tal cual.
// El secreto es de solo escritura: vacío conserva el guardado. Puro: se prueba sin UI.
import type { MessageKey } from "../i18n";
import { SECRET_METHODS } from "./oauth-grants";

/** Métodos de autenticación del cliente en el token endpoint (vacío = el del servidor por defecto). */
export const AUTH_METHOD_CHOICES: readonly string[] = SECRET_METHODS;

export type GenericKind = "oidc_federation" | "ldap" | "remote_verifier";

export interface GenericField {
  readonly key: string;
  readonly kind: "text" | "list" | "boolean" | "choice";
  readonly required: boolean;
  readonly label: MessageKey;
}

export interface GenericSchema {
  readonly fields: readonly GenericField[];
  /** Etiqueta del secreto de solo escritura, o `undefined` si el tipo no lo carga a mano. */
  readonly secretLabel?: MessageKey;
  /** El servidor genera el secreto (clave compartida): se rota con `rotateSecret`, se ve una vez. */
  readonly rotatable?: boolean;
}

const f = (
  key: string,
  kind: GenericField["kind"],
  required: boolean,
  label: MessageKey,
): GenericField => ({ key, kind, required, label });

export const GENERIC_SCHEMAS: Readonly<Record<GenericKind, GenericSchema>> = {
  oidc_federation: {
    secretLabel: "sources.g.oidc.secret",
    fields: [
      f("issuer", "text", true, "sources.g.issuer"),
      f("clientId", "text", true, "sources.g.clientId"),
      f("authorizationEndpoint", "text", true, "sources.g.authorizationEndpoint"),
      f("tokenEndpoint", "text", true, "sources.g.tokenEndpoint"),
      f("jwksUri", "text", false, "sources.g.jwksUri"),
      f("scope", "text", false, "sources.g.scope"),
      f("emailClaim", "text", false, "sources.g.emailClaim"),
      f("nameClaim", "text", false, "sources.g.nameClaim"),
      f("tokenAuthMethod", "choice", false, "sources.g.tokenAuthMethod"),
      f("allowedAlgs", "list", false, "sources.g.allowedAlgs"),
      f("nativeClientIds", "list", false, "sources.f.nativeClientIds"),
      f("trustUnverifiedEmail", "boolean", false, "sources.g.trustUnverifiedEmail"),
      f("linkByVerifiedEmail", "boolean", false, "sources.f.linkByVerifiedEmail"),
    ],
  },
  ldap: {
    secretLabel: "sources.g.ldap.secret",
    fields: [
      f("url", "text", true, "sources.g.ldapUrl"),
      f("baseDn", "text", true, "sources.g.baseDn"),
      f("bindDn", "text", false, "sources.g.bindDn"),
      f("loginAttribute", "text", false, "sources.g.loginAttribute"),
      f("subjectAttribute", "text", false, "sources.g.subjectAttribute"),
      f("emailAttribute", "text", false, "sources.g.emailAttribute"),
      f("nameAttribute", "text", false, "sources.g.nameAttribute"),
      f("startTls", "boolean", false, "sources.g.startTls"),
    ],
  },
  remote_verifier: {
    rotatable: true,
    fields: [
      f("url", "text", true, "sources.g.verifierUrl"),
      f("trustEmail", "boolean", false, "sources.g.trustEmail"),
    ],
  },
};

export const genericSchemaOf = (kind: string): GenericSchema | undefined =>
  Object.hasOwn(GENERIC_SCHEMAS, kind) ? GENERIC_SCHEMAS[kind as GenericKind] : undefined;

const splitList = (raw: string): string[] =>
  raw
    .split(",")
    .map((x) => x.trim())
    .filter((x) => x !== "");

/**
 * Config resultante: parte de la vigente y pisa solo los campos del esquema (texto o lista vacía = se
 * quita la clave; un booleano apagado se guarda `false`). El secreto vacío no se manda.
 */
export function genericEditedConfig(
  schema: GenericSchema,
  current: Readonly<Record<string, unknown>>,
  data: FormData,
): {
  readonly config: Record<string, unknown>;
  readonly secret: string | undefined;
  readonly rotateSecret: boolean;
} {
  const config: Record<string, unknown> = { ...current };
  for (const field of schema.fields) {
    const raw = data.get(`gf.${field.key}`);
    const value = typeof raw === "string" ? raw : "";
    if (field.kind === "boolean") {
      // Apagado no agrega la clave: solo pisa con `false` una que ya existía.
      if (raw === "on") config[field.key] = true;
      else if (field.key in config) config[field.key] = false;
    } else if (field.kind === "choice") {
      if (value !== "" && !AUTH_METHOD_CHOICES.includes(value)) continue;
      if (value === "") {
        // eslint-disable-next-line @typescript-eslint/no-dynamic-delete -- clave de un mapa de config
        delete config[field.key];
      } else config[field.key] = value;
    } else if (value.trim() === "") {
      // eslint-disable-next-line @typescript-eslint/no-dynamic-delete -- clave de un mapa de config
      delete config[field.key];
    } else {
      config[field.key] = field.kind === "list" ? splitList(value) : value.trim();
    }
  }
  const rawSecret = data.get("gf.secret");
  const secret =
    schema.secretLabel !== undefined && typeof rawSecret === "string" && rawSecret.trim() !== ""
      ? rawSecret
      : undefined;
  return {
    config,
    secret,
    rotateSecret: schema.rotatable === true && data.get("gf.rotate") === "on",
  };
}
