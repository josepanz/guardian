// Catálogo cerrado de eventos de seguridad (`AUDIT_CODES`). Patrón: tabla de códigos con plantilla
// i18n (es/en/pt) y esquema de detalle por código. Cada evento nuevo lleva un código, un detalle
// tipado y el trace id, y los tres entran al MAC de la cadena (canonicalización `ac2`,
// spec/AUDIT-CHAIN.md §2.1). Lo legible (`name`, `description`) NO se guarda: se genera al mostrar
// a partir del código y el detalle, nunca con texto libre de una persona. El detalle solo admite
// cadenas de un alfabeto seguro (ids y códigos), enteros y booleanos: sin secretos ni PII.
//
// Los eventos anteriores a esta versión (`ac1`) no tienen código guardado; `resolveAuditCode` los
// clasifica por su `action` para mostrarlos con nombre, sin tocar su hash.
import type { AuditDetailValue } from "@josepanz/guardian-core";
import { AUDIT_TEXTS_PT } from "./audit-codes.pt";

/** Idiomas del catálogo. Agregar uno: sumarlo acá y su tabla de textos (como `audit-codes.pt.ts`). */
export const AUDIT_LOCALES = ["es", "en", "pt"] as const;
export type AuditLocale = (typeof AUDIT_LOCALES)[number];
export const DEFAULT_AUDIT_LOCALE: AuditLocale = "es";
export type DetailKind = "string" | "integer" | "boolean";
export type AuditDetail = Readonly<Record<string, AuditDetailValue>>;

interface CodeSpec {
  /** Claves admitidas del detalle (todas opcionales) y su tipo. */
  readonly detail: Readonly<Record<string, DetailKind>>;
  readonly name: Readonly<Record<"es" | "en", string>>;
  /** Plantilla con `{{clave}}` del detalle; una clave ausente se rinde vacía. */
  readonly description: Readonly<Record<"es" | "en", string>>;
}

const T = (
  es: string,
  en: string,
  esDesc: string,
  enDesc: string,
  detail: Readonly<Record<string, DetailKind>> = {},
): CodeSpec => ({ detail, name: { es, en }, description: { es: esDesc, en: enDesc } });

const REASON = { reason: "string" } as const;
const CLIENT = { clientId: "string", reason: "string" } as const;
/** Como `CLIENT`, más el origen del flujo (`native` = API de login nativo; ausente = navegador). */
const CLIENT_ORIGIN = { clientId: "string", reason: "string", origin: "string" } as const;
const ATTESTATION = {
  clientId: "string",
  reason: "string",
  origin: "string",
  mode: "string",
} as const;
const FLOW_DETAIL = {
  flow: "string",
  resourceId: "string",
  matchedBy: "string",
  emailHash: "string",
} as const;
const CONFIG = { resource: "string", resourceId: "string", verb: "string" } as const;

export const AUDIT_CODES = {
  // --- autenticación y sesión
  LOGIN_SUCCEEDED: T(
    "Inicio de sesión",
    "Sign-in",
    "Inicio de sesión correcto en el cliente {{clientId}}.",
    "Successful sign-in to client {{clientId}}.",
    CLIENT_ORIGIN,
  ),
  LOGIN_FAILED: T(
    "Inicio de sesión fallido",
    "Failed sign-in",
    "Credenciales incorrectas o cuenta no disponible ({{reason}}).",
    "Wrong credentials or unavailable account ({{reason}}).",
    CLIENT_ORIGIN,
  ),
  LOGIN_BLOCKED: T(
    "Inicio de sesión bloqueado",
    "Sign-in blocked",
    "El inicio de sesión se bloqueó por demasiados intentos desde la misma IP ({{reason}}).",
    "Sign-in was blocked after too many attempts from the same IP ({{reason}}).",
    CLIENT_ORIGIN,
  ),
  LOGIN_PASSKEY_SUCCEEDED: T(
    "Inicio de sesión con passkey",
    "Passkey sign-in",
    "Inicio de sesión sin contraseña con passkey.",
    "Passwordless sign-in with a passkey.",
    CLIENT,
  ),
  LOGIN_PASSKEY_FAILED: T(
    "Passkey rechazada",
    "Passkey rejected",
    "Falló el inicio de sesión con passkey ({{reason}}).",
    "Passkey sign-in failed ({{reason}}).",
    CLIENT,
  ),
  LOGOUT: T(
    "Cierre de sesión",
    "Sign-out",
    "Se cerró la sesión.",
    "The session was closed.",
    CLIENT,
  ),
  JIT_PROVISIONED: T(
    "Usuario aprovisionado",
    "User provisioned",
    "Se creó un usuario desde una fuente de identidad externa.",
    "A user was created from an external identity source.",
    { resource: "string", resourceId: "string", reason: "string" },
  ),
  JIT_LINKED: T(
    "Cuenta vinculada por email",
    "Account linked by email",
    "Una cuenta local se vinculó a una fuente de identidad externa por email verificado ({{reason}}).",
    "A local account was linked to an external identity source by verified email ({{reason}}).",
    { resource: "string", resourceId: "string", reason: "string" },
  ),
  JIT_DENIED: T(
    "Aprovisionamiento denegado",
    "Provisioning denied",
    "Se negó el alta de un usuario externo ({{reason}}).",
    "Creating an external user was denied ({{reason}}).",
    { resource: "string", resourceId: "string", reason: "string" },
  ),
  // --- segundo factor
  MFA_VERIFIED: T(
    "Segundo factor verificado",
    "Second factor verified",
    "Se verificó el segundo factor ({{method}}).",
    "The second factor was verified ({{method}}).",
    { method: "string", clientId: "string", origin: "string" },
  ),
  MFA_VERIFY_FAILED: T(
    "Segundo factor rechazado",
    "Second factor rejected",
    "Falló la verificación del segundo factor ({{method}}, {{reason}}).",
    "Second factor verification failed ({{method}}, {{reason}}).",
    { method: "string", clientId: "string", reason: "string", origin: "string" },
  ),
  MFA_ENROLLED: T(
    "Factor registrado",
    "Factor enrolled",
    "Se registró un factor de autenticación ({{method}}).",
    "An authentication factor was enrolled ({{method}}).",
    { method: "string", clientId: "string" },
  ),
  MFA_ENROLL_FAILED: T(
    "Registro de factor fallido",
    "Factor enrollment failed",
    "No se pudo registrar el factor ({{method}}, {{reason}}).",
    "The factor could not be enrolled ({{method}}, {{reason}}).",
    { method: "string", clientId: "string", reason: "string" },
  ),
  // --- tokens y credenciales
  TOKEN_ISSUED: T(
    "Token emitido",
    "Token issued",
    "Se emitió un token.",
    "A token was issued.",
    CLIENT,
  ),
  TOKEN_DENIED: T(
    "Emisión de token denegada",
    "Token issuance denied",
    "Se rechazó la emisión de un token ({{reason}}).",
    "Token issuance was rejected ({{reason}}).",
    CLIENT,
  ),
  REFRESH_REUSE_DETECTED: T(
    "Reuso de refresh token",
    "Refresh token reuse",
    "Se detectó el reuso de un refresh token; se revocó la familia.",
    "A refresh token reuse was detected; the family was revoked.",
    CLIENT,
  ),
  AUTH_CODE_REUSE_DETECTED: T(
    "Reuso de código de autorización",
    "Authorization code reuse",
    "Se detectó el reuso de un código de autorización.",
    "An authorization code reuse was detected.",
    CLIENT,
  ),
  CLIENT_AUTH_SUCCEEDED: T(
    "Cliente autenticado",
    "Client authenticated",
    "Un cliente de API se autenticó.",
    "An API client authenticated.",
    { ...CLIENT, mode: "string" },
  ),
  CLIENT_AUTH_FAILED: T(
    "Autenticación de cliente fallida",
    "Client authentication failed",
    "Falló la autenticación de un cliente de API ({{reason}}).",
    "An API client failed to authenticate ({{reason}}).",
    { ...CLIENT, mode: "string" },
  ),
  CLIENT_ACCESS_DENIED: T(
    "Acceso de cliente denegado",
    "Client access denied",
    "Un cliente de API intentó acceder sin permiso ({{reason}}).",
    "An API client tried to access without permission ({{reason}}).",
    REASON,
  ),
  CREDENTIALS_VERIFIED: T(
    "Credencial verificada",
    "Credential verified",
    "Se verificó una credencial de un integrador.",
    "An integrator credential was verified.",
    { ok: "boolean", reason: "string" },
  ),
  // --- administración y acceso
  ADMIN_ACCESS_DENIED: T(
    "Acceso administrativo denegado",
    "Administrative access denied",
    "Se denegó el acceso a una ruta de administración ({{reason}}).",
    "Access to an administration route was denied ({{reason}}).",
    REASON,
  ),
  MAKER_CHECKER_SUBMITTED: T(
    "Pedido de aprobación",
    "Approval requested",
    "Se pidió aprobación para {{reason}}.",
    "Approval was requested for {{reason}}.",
    { resourceId: "string", reason: "string" },
  ),
  MAKER_CHECKER_APPROVED: T(
    "Pedido aprobado",
    "Request approved",
    "Se aprobó un pedido de aprobación ({{reason}}).",
    "An approval request was approved ({{reason}}).",
    { resourceId: "string", reason: "string" },
  ),
  MAKER_CHECKER_APPROVAL_FAILED: T(
    "Aprobación sin efecto",
    "Approval had no effect",
    "Se intentó aprobar un pedido, pero no se pudo ejecutar y sigue pendiente ({{reason}}).",
    "An approval was attempted but could not be executed; the request stays pending ({{reason}}).",
    { resourceId: "string", reason: "string" },
  ),
  MAKER_CHECKER_REJECTED: T(
    "Pedido rechazado",
    "Request rejected",
    "Se rechazó un pedido de aprobación ({{reason}}).",
    "An approval request was rejected ({{reason}}).",
    { resourceId: "string", reason: "string" },
  ),
  // --- claves
  KEY_GENERATED: T(
    "Clave generada",
    "Key generated",
    "Se generó una clave de firma.",
    "A signing key was generated.",
    { resourceId: "string" },
  ),
  KEY_ROTATED: T(
    "Clave rotada",
    "Key rotated",
    "Se rotó la clave de firma.",
    "The signing key was rotated.",
    { resourceId: "string" },
  ),
  KEY_ACCESS_DENIED: T(
    "Uso de clave rechazado",
    "Key use rejected",
    "Se rechazó un uso no permitido de una clave ({{reason}}).",
    "A disallowed key use was rejected ({{reason}}).",
    { resourceId: "string", reason: "string" },
  ),
  KEY_EXPORTED: T(
    "Clave exportada",
    "Key exported",
    "Se exportó una clave.",
    "A key was exported.",
    { resourceId: "string" },
  ),
  KEY_IMPORTED: T(
    "Clave importada",
    "Key imported",
    "Se importó una clave.",
    "A key was imported.",
    { resourceId: "string" },
  ),
  // Master key versionada en base (oleada 14c): activación, retiro y verificación por la API.
  MASTER_KEY_ROTATED: T(
    "Master key rotada",
    "Master key rotated",
    "Se activó la versión {{version}} de la master key.",
    "Master key version {{version}} was activated.",
    { version: "integer" },
  ),
  MASTER_KEY_RETIRED: T(
    "Master key retirada",
    "Master key retired",
    "Se retiró la versión {{version}} de la master key.",
    "Master key version {{version}} was retired.",
    { version: "integer" },
  ),
  MASTER_KEY_VERIFIED: T(
    "Master key verificada",
    "Master key verified",
    "Se verificó la master key (KCV).",
    "The master key was verified (KCV).",
    { version: "integer", ok: "boolean" },
  ),
  // --- auditoría
  AUDIT_CHAIN_VERIFIED: T(
    "Cadena de auditoría verificada",
    "Audit chain verified",
    "Se verificó la cadena de auditoría.",
    "The audit chain was verified.",
    { ok: "boolean", reason: "string" },
  ),
  DATA_AUDIT_ANCHORED: T(
    "Auditoría de datos anclada",
    "Data audit anchored",
    "Se ancló la cabeza del log de auditoría de datos.",
    "The data audit log head was anchored.",
    { reason: "string" },
  ),
  // --- cambios de configuración
  LOGIN_POLICY_CHANGED: T(
    "Política de login cambiada",
    "Login policy changed",
    "Se cambió la política de intentos y bloqueos del tenant.",
    "The tenant's failed-attempt and lockout policy was changed.",
    {},
  ),
  PLATFORM_LOGIN_POLICY_CHANGED: T(
    "Política de login de plataforma cambiada",
    "Platform login policy changed",
    "Se cambió la política de bloqueo por IP de la plataforma.",
    "The platform IP lockout policy was changed.",
    {},
  ),
  BRANDING_CHANGED: T(
    "Branding cambiado",
    "Branding changed",
    "Se cambió el branding del tenant.",
    "The tenant branding was changed.",
    {},
  ),
  PLATFORM_BRANDING_CHANGED: T(
    "Branding de plataforma cambiado",
    "Platform branding changed",
    "Se cambió el branding de la plataforma.",
    "The platform branding was changed.",
    {},
  ),
  NOTIFICATION_PROVIDER_CHANGED: T(
    "Proveedor de notificación cambiado",
    "Notification provider changed",
    "Se aplicó «{{verb}}» a un proveedor de notificación.",
    "“{{verb}}” was applied to a notification provider.",
    { resourceId: "string", verb: "string" },
  ),
  NOTIFICATION_PROVIDER_TESTED: T(
    "Prueba de proveedor de notificación",
    "Notification provider test",
    "Se probó el envío por un proveedor de notificación.",
    "A notification provider send was tested.",
    { resourceId: "string", ok: "boolean", reason: "string" },
  ),
  SIGNING_KEY_ROTATED: T(
    "Rotación de claves de firma pedida",
    "Signing key rotation requested",
    "Se pre-publicó una clave de firma nueva ({{resourceId}}).",
    "A new signing key was pre-published ({{resourceId}}).",
    { resourceId: "string" },
  ),
  SIGNING_KEY_RETIRED: T(
    "Clave de firma retirada",
    "Signing key retired",
    "Se retiró una clave de firma ({{resourceId}}).",
    "A signing key was retired ({{resourceId}}).",
    { resourceId: "string" },
  ),
  PURGE_REQUESTED: T(
    "Purga bajo demanda",
    "On-demand purge",
    "Se pidió la purga de filas vencidas ({{total}} filas).",
    "An expired-rows purge was requested ({{total}} rows).",
    { purged: "boolean", total: "integer" },
  ),
  // --- documentos legales (oleada 19d)
  LEGAL_ACCEPTED: T(
    "Términos aceptados",
    "Terms accepted",
    "Una persona aceptó la versión vigente del documento legal {{resourceId}}.",
    "A person accepted the current version of legal document {{resourceId}}.",
    { resourceId: "string" },
  ),
  LEGAL_EXPORTED: T(
    "Aceptaciones exportadas",
    "Acceptances exported",
    "Se exportó el CSV de aceptaciones del documento legal {{resourceId}}.",
    "The acceptances CSV of legal document {{resourceId}} was exported.",
    { resourceId: "string" },
  ),
  // --- federación (oleada 20a): el binding del navegador no coincide; sin valores de cookie ni hashes
  FEDERATION_BINDING_MISMATCH: T(
    "Binding de federación no coincide",
    "Federation binding mismatch",
    "Un callback de federación llegó desde un navegador distinto del que inició el flujo (fuente {{source}}, interacción {{interaction}}); se descartó.",
    "A federation callback arrived from a different browser than the one that started the flow (source {{source}}, interaction {{interaction}}); it was discarded.",
    { source: "string", interaction: "string", reason: "string" },
  ),
  // --- notificación server-to-server de Apple (oleada 20d): sin `sub`, correo ni tokens; solo ids internos
  FEDERATION_APPLE_NOTIFICATION: T(
    "Notificación de Apple recibida",
    "Apple notification received",
    "Apple notificó «{{reason}}» para la fuente {{source}} (usuario {{user}}; identidad desvinculada: {{unlinked}}).",
    "Apple notified “{{reason}}” for source {{source}} (user {{user}}; identity unlinked: {{unlinked}}).",
    { source: "string", reason: "string", user: "string", unlinked: "boolean" },
  ),
  // --- interacción OAuth ligada al navegador (oleada 20d): sin valores de cookie ni hashes
  INTERACTION_BINDING_MISMATCH: T(
    "Interacción desde otro navegador",
    "Interaction from another browser",
    "Se rechazó un paso de la interacción {{interaction}} (cliente {{clientId}}): no venía del navegador que la inició.",
    "A step of interaction {{interaction}} (client {{clientId}}) was rejected: it did not come from the browser that started it.",
    { interaction: "string", clientId: "string", reason: "string" },
  ),
  // --- atestación de app del login nativo (oleada 20c): solo códigos de motivo, nunca tokens ni claves
  APP_ATTESTATION_VERIFIED: T(
    "Atestación de app verificada",
    "App attestation verified",
    "La app del cliente {{clientId}} pasó la atestación ({{reason}}, modo {{mode}}).",
    "The app of client {{clientId}} passed attestation ({{reason}}, mode {{mode}}).",
    ATTESTATION,
  ),
  APP_ATTESTATION_FAILED: T(
    "Atestación de app fallida",
    "App attestation failed",
    "La atestación de la app del cliente {{clientId}} falló o faltó ({{reason}}, modo {{mode}}).",
    "App attestation for client {{clientId}} failed or was missing ({{reason}}, mode {{mode}}).",
    ATTESTATION,
  ),
  CLIENT_ATTESTATION_CHANGED: T(
    "Atestación de app del cliente cambiada",
    "Client app attestation changed",
    "Se cambió la configuración de atestación de app de un cliente nativo ({{resourceId}}).",
    "The app attestation settings of a native client were changed ({{resourceId}}).",
    { resourceId: "string" },
  ),
  // --- importación masiva de usuarios (oleada 20a): solo conteos, nunca hashes ni correos
  USERS_IMPORTED: T(
    "Usuarios importados",
    "Users imported",
    "Importación de usuarios: {{created}} creados, {{skipped}} omitidos, {{rejected}} rechazados (simulación: {{dryRun}}).",
    "Users import: {{created}} created, {{skipped}} skipped, {{rejected}} rejected (dry run: {{dryRun}}).",
    { created: "integer", skipped: "integer", rejected: "integer", dryRun: "boolean" },
  ),
  TOKEN_PROFILE_CHANGED: T(
    "Perfil de firma de tokens cambiado",
    "Token signing profile changed",
    "Se cambió el perfil criptográfico de firma de tokens ({{resourceId}}).",
    "The token signing profile was changed ({{resourceId}}).",
    { resourceId: "string" },
  ),
  CLIENT_TRUSTED_FIRST_PARTY_CHANGED: T(
    "Cliente nativo de confianza cambiado",
    "Native client trust flag changed",
    "Se cambió la marca de cliente propio de confianza de una app nativa ({{resourceId}}).",
    "The first-party trust flag of a native app client was changed ({{resourceId}}).",
    { resourceId: "string" },
  ),
  CLIENT_RESOURCE_ALLOWLIST_CHANGED: T(
    "Allowlist de recursos del cliente cambiada",
    "Client resource allowlist changed",
    "Se cambió la lista de recursos (audiencias) que un cliente OAuth puede pedir ({{resourceId}}).",
    "The list of resources (audiences) an OAuth client may request was changed ({{resourceId}}).",
    { resourceId: "string" },
  ),
  MFA_POLICY_CHANGED: T(
    "Política MFA cambiada",
    "MFA policy changed",
    "Se cambió la política MFA ({{resourceId}}).",
    "The MFA policy was changed ({{resourceId}}).",
    { resourceId: "string" },
  ),
  WEBHOOK_REDELIVERED: T(
    "Evento de webhook reentregado",
    "Webhook event redelivered",
    "Se reentregó un evento a un webhook ({{resourceId}}).",
    "An event was redelivered to a webhook ({{resourceId}}).",
    { resourceId: "string" },
  ),
  WEBHOOK_TEST_SENT: T(
    "Evento de prueba de webhook enviado",
    "Webhook test event sent",
    "Se envió un evento de prueba a un webhook ({{resourceId}}).",
    "A test event was sent to a webhook ({{resourceId}}).",
    { resourceId: "string" },
  ),
  DEVICE_AUTHORIZATION_STARTED: T(
    "Autorización de dispositivo iniciada",
    "Device authorization started",
    "Un dispositivo pidió autorización (device grant) para el cliente {{clientId}}.",
    "A device requested authorization (device grant) for client {{clientId}}.",
    CLIENT,
  ),
  DEVICE_AUTHORIZATION_APPROVED: T(
    "Dispositivo autorizado",
    "Device authorized",
    "Un usuario aprobó la autorización de un dispositivo del cliente {{clientId}}.",
    "A user approved a device authorization for client {{clientId}}.",
    CLIENT,
  ),
  DEVICE_AUTHORIZATION_DENIED: T(
    "Dispositivo rechazado",
    "Device denied",
    "Un usuario rechazó la autorización de un dispositivo del cliente {{clientId}}.",
    "A user denied a device authorization for client {{clientId}}.",
    CLIENT,
  ),
  DEVICE_USER_CODE_LOCKED: T(
    "Código de dispositivo bloqueado",
    "Device code locked",
    "Se bloqueó una autorización de dispositivo por demasiados códigos incorrectos ({{reason}}).",
    "A device authorization was locked after too many wrong codes ({{reason}}).",
    REASON,
  ),
  MAKER_CHECKER_POLICY_CHANGED: T(
    "Política de doble control cambiada",
    "Maker-checker policy changed",
    "Se cambió la política de doble control del tenant.",
    "The tenant's maker-checker policy was changed.",
    {},
  ),
  IDENTITY_MAPPING_SYNCED: T(
    "Mapeo de identidad resincronizado",
    "Identity mapping resynced",
    "Se resincronizaron los roles y claims mapeados de un usuario ({{rolesAdded}} roles agregados, {{rolesRemoved}} quitados, {{claims}} claims).",
    "A user's mapped roles and claims were resynced ({{rolesAdded}} roles added, {{rolesRemoved}} removed, {{claims}} claims).",
    { resourceId: "string", rolesAdded: "integer", rolesRemoved: "integer", claims: "integer" },
  ),
  CONFIG_CREATED: T(
    "Configuración creada",
    "Configuration created",
    "Se creó {{resource}}.",
    "{{resource}} was created.",
    CONFIG,
  ),
  CONFIG_UPDATED: T(
    "Configuración cambiada",
    "Configuration changed",
    "Se cambió {{resource}} ({{verb}}).",
    "{{resource}} was changed ({{verb}}).",
    CONFIG,
  ),
  CONFIG_DELETED: T(
    "Configuración borrada",
    "Configuration deleted",
    "Se borró {{resource}}.",
    "{{resource}} was deleted.",
    CONFIG,
  ),
  CONFIG_RESTORED: T(
    "Configuración restaurada",
    "Configuration restored",
    "Se restauró {{resource}}.",
    "{{resource}} was restored.",
    CONFIG,
  ),
  // --- reglas de email (oleada 15a)
  EMAIL_RULESET_CHANGED: T(
    "Ruleset de email cambiado",
    "Email ruleset changed",
    "Se cambió el ruleset de email {{resourceId}} ({{verb}}).",
    "Email ruleset {{resourceId}} was changed ({{verb}}).",
    CONFIG,
  ),
  EMAIL_RULES_CHANGED: T(
    "Regla de email cambiada",
    "Email rule changed",
    "Se cambió una regla del ruleset de email {{resourceId}} ({{verb}}).",
    "A rule of email ruleset {{resourceId}} was changed ({{verb}}).",
    CONFIG,
  ),
  EMAIL_RULES_IMPORTED: T(
    "Reglas de email importadas",
    "Email rules imported",
    "Se importaron {{created}} reglas al ruleset de email {{resourceId}} ({{skipped}} omitidas).",
    "{{created}} rules were imported into email ruleset {{resourceId}} ({{skipped}} skipped).",
    { resourceId: "string", created: "integer", skipped: "integer" },
  ),
  // --- reglas de email en los flujos propios (oleada 16a)
  EMAIL_RULES_FLOWS_CHANGED: T(
    "Uso de reglas de email cambiado",
    "Email rules usage changed",
    "Se cambió dónde se aplican las reglas de email en los flujos propios del tenant.",
    "Where email rules apply in the tenant's own flows was changed.",
  ),
  EMAIL_RULES_FLOW_BLOCKED: T(
    "Email rechazado por reglas",
    "Email rejected by rules",
    "El flujo {{flow}} rechazó un email con el ruleset {{resourceId}} ({{matchedBy}}, huella {{emailHash}}).",
    "The {{flow}} flow rejected an email using ruleset {{resourceId}} ({{matchedBy}}, fingerprint {{emailHash}}).",
    FLOW_DETAIL,
  ),
  EMAIL_RULES_FLOW_SHADOW: T(
    "Email que las reglas habrían rechazado",
    "Email the rules would have rejected",
    "Modo sombra: el flujo {{flow}} habría rechazado un email con el ruleset {{resourceId}} ({{matchedBy}}, huella {{emailHash}}); se dejó pasar.",
    "Shadow mode: the {{flow}} flow would have rejected an email using ruleset {{resourceId}} ({{matchedBy}}, fingerprint {{emailHash}}); it was let through.",
    FLOW_DETAIL,
  ),
  EMAIL_RULES_FLOW_CONFIG_ERROR: T(
    "Error de configuración de reglas de email",
    "Email rules configuration error",
    "El flujo {{flow}} no pudo evaluar el ruleset {{resourceId}} ({{matchedBy}}, huella {{emailHash}}); en modo enforce se rechazó (fallo cerrado).",
    "The {{flow}} flow could not evaluate ruleset {{resourceId}} ({{matchedBy}}, fingerprint {{emailHash}}); in enforce mode it was rejected (fail closed).",
    FLOW_DETAIL,
  ),
  // --- captcha (oleada 15b)
  CAPTCHA_BYPASS_CHANGED: T(
    "Bypass del captcha cambiado",
    "Captcha bypass changed",
    "Se cambió el comportamiento del sitio de captcha {{resourceId}} al suspenderse ({{reason}}).",
    "The behavior of captcha site {{resourceId}} while suspended was changed ({{reason}}).",
    { resourceId: "string", reason: "string" },
  ),
  CAPTCHA_GATEWAY_SECRET_CHANGED: T(
    "Secreta del proveedor de captcha reemplazada",
    "Captcha provider secret replaced",
    "Se reemplazó la secreta del proveedor del sitio de captcha {{resourceId}} ({{reason}}).",
    "The provider secret of captcha site {{resourceId}} was replaced ({{reason}}).",
    { resourceId: "string", reason: "string" },
  ),
  CAPTCHA_CLIENT_DATA_CLEARED: T(
    "IP y User-Agent del captcha borrados",
    "Captcha client data cleared",
    "Se borraron la IP y el User-Agent en claro guardados en los eventos del sitio de captcha {{resourceId}} ({{reason}}).",
    "The plain IP and User-Agent stored in the events of captcha site {{resourceId}} were deleted ({{reason}}).",
    { resourceId: "string", reason: "string" },
  ),
  CAPTCHA_EVENTS_EXPORTED: T(
    "Eventos de captcha exportados",
    "Captcha events exported",
    "Se exportaron eventos del sitio de captcha {{resourceId}}, que pueden incluir IP y User-Agent ({{reason}}).",
    "Events of captcha site {{resourceId}} were exported; they may include IP and User-Agent ({{reason}}).",
    { resourceId: "string", reason: "string" },
  ),
  // --- sin clasificar (acción que el catálogo todavía no conoce)
  OTHER_EVENT: T(
    "Evento",
    "Event",
    "Evento de seguridad ({{action}}).",
    "Security event ({{action}}).",
    { action: "string", reason: "string" },
  ),
} as const satisfies Record<string, CodeSpec>;

export type AuditCode = keyof typeof AUDIT_CODES;
export const AUDIT_CODE_LIST = Object.keys(AUDIT_CODES) as readonly AuditCode[];
export const isAuditCode = (v: unknown): v is AuditCode =>
  typeof v === "string" && Object.hasOwn(AUDIT_CODES, v);

// ---------------------------------------------------------------- detalle (validación)

const SAFE = /^[A-Za-z0-9._:-]{1,64}$/;
const SAFE_INT_MAX = Number.MAX_SAFE_INTEGER;

/** Valida el detalle contra el esquema del código: solo claves declaradas y del tipo declarado. */
export function validateDetail(code: AuditCode, detail: unknown): detail is AuditDetail {
  if (typeof detail !== "object" || detail === null || Array.isArray(detail)) return false;
  const schema: Readonly<Record<string, DetailKind>> = AUDIT_CODES[code].detail;
  for (const [key, value] of Object.entries(detail)) {
    const kind = schema[key];
    if (kind === undefined) return false;
    if (kind === "string" && !(typeof value === "string" && SAFE.test(value))) return false;
    if (
      kind === "integer" &&
      !(typeof value === "number" && Number.isSafeInteger(value) && Math.abs(value) <= SAFE_INT_MAX)
    )
      return false;
    if (kind === "boolean" && typeof value !== "boolean") return false;
  }
  return true;
}

// ---------------------------------------------------------------- clasificación de lo existente

export interface ClassifiableEvent {
  readonly action: string;
  readonly resource?: string | undefined;
  readonly outcome: "success" | "failure" | "denied";
  readonly reason?: string | undefined;
  /** Origen del flujo (`native` en la API de login nativo); solo lo registran los códigos que lo declaran. */
  readonly origin?: string | undefined;
}

const ok = (e: ClassifiableEvent): boolean => e.outcome === "success";
const safe = (v: string | undefined): string | undefined =>
  v !== undefined && SAFE.test(v) ? v : undefined;

/** Código del catálogo para un evento por su `action`/`outcome`/`reason` (reglas en orden). */
export function resolveAuditCode(e: ClassifiableEvent): AuditCode {
  const a = e.action;
  switch (a) {
    case "login":
      return ok(e)
        ? "LOGIN_SUCCEEDED"
        : e.reason === "IP_LOCKED"
          ? "LOGIN_BLOCKED"
          : "LOGIN_FAILED";
    case "login.passkey":
      return ok(e) ? "LOGIN_PASSKEY_SUCCEEDED" : "LOGIN_PASSKEY_FAILED";
    case "logout":
      return "LOGOUT";
    case "jit.link":
      return "JIT_LINKED";
    case "jit":
      return ok(e) ? "JIT_PROVISIONED" : "JIT_DENIED";
    case "token.issue":
      return ok(e) ? "TOKEN_ISSUED" : "TOKEN_DENIED";
    case "refresh.reuse":
      return "REFRESH_REUSE_DETECTED";
    case "code.reuse":
      return "AUTH_CODE_REUSE_DETECTED";
    case "client.auth":
      return ok(e) ? "CLIENT_AUTH_SUCCEEDED" : "CLIENT_AUTH_FAILED";
    case "client.access":
      return "CLIENT_ACCESS_DENIED";
    case "credentials.verify":
      return "CREDENTIALS_VERIFIED";
    case "admin.access":
      return "ADMIN_ACCESS_DENIED";
    case "maker-checker.submit":
      return "MAKER_CHECKER_SUBMITTED";
    case "maker-checker.approve":
      return ok(e) ? "MAKER_CHECKER_APPROVED" : "MAKER_CHECKER_APPROVAL_FAILED";
    case "maker-checker.reject":
      return "MAKER_CHECKER_REJECTED";
    case "key.generate":
      return "KEY_GENERATED";
    case "key.rotate":
      return "KEY_ROTATED";
    case "key.reject":
      return "KEY_ACCESS_DENIED";
    case "key.export":
      return "KEY_EXPORTED";
    case "key.import":
      return "KEY_IMPORTED";
    case "admin.audit.verify":
      return "AUDIT_CHAIN_VERIFIED";
    case "data_audit.anchor":
      return "DATA_AUDIT_ANCHORED";
    case "admin.login-policy.update":
      return "LOGIN_POLICY_CHANGED";
    case "admin.platform.login-policy.update":
      return "PLATFORM_LOGIN_POLICY_CHANGED";
    case "admin.branding.update":
      return "BRANDING_CHANGED";
    case "admin.platform.branding.update":
      return "PLATFORM_BRANDING_CHANGED";
    case "admin.notification-providers.test":
      return "NOTIFICATION_PROVIDER_TESTED";
    case "admin.signing-keys.rotate":
    case "admin.signing-keys.rotate-pq":
      return "SIGNING_KEY_ROTATED";
    case "admin.tenants.update-mfa-policy":
    case "admin.oauth-clients.update-mfa-policy":
      return "MFA_POLICY_CHANGED";
    case "admin.oauth-clients.update-trusted-first-party":
      return "CLIENT_TRUSTED_FIRST_PARTY_CHANGED";
    case "admin.oauth-clients.update-resource-allowlist":
      return "CLIENT_RESOURCE_ALLOWLIST_CHANGED";
    case "admin.tenants.update-token-profile":
    case "admin.oauth-clients.update-token-profile":
      return "TOKEN_PROFILE_CHANGED";
    case "admin.webhooks.redeliver":
      return "WEBHOOK_REDELIVERED";
    case "admin.webhooks.test":
      return "WEBHOOK_TEST_SENT";
    case "device.start":
      return "DEVICE_AUTHORIZATION_STARTED";
    case "device.approve":
      return "DEVICE_AUTHORIZATION_APPROVED";
    case "device.deny":
      return "DEVICE_AUTHORIZATION_DENIED";
    case "device.lock":
      return "DEVICE_USER_CODE_LOCKED";
    case "admin.signing-keys.retire":
      return "SIGNING_KEY_RETIRED";
    case "admin.maintenance.purge":
      return "PURGE_REQUESTED";
    case "legal.accept":
      return "LEGAL_ACCEPTED";
    case "admin.legal.export":
      return "LEGAL_EXPORTED";
    case "admin.users.import":
      return "USERS_IMPORTED";
    case "native.attestation":
      return ok(e) ? "APP_ATTESTATION_VERIFIED" : "APP_ATTESTATION_FAILED";
    case "admin.oauth-clients.update-attestation":
      return "CLIENT_ATTESTATION_CHANGED";
    case "federation.binding-mismatch":
      return "FEDERATION_BINDING_MISMATCH";
    case "federation.apple-notification":
      return "FEDERATION_APPLE_NOTIFICATION";
    case "interaction.binding-mismatch":
      return "INTERACTION_BINDING_MISMATCH";
    case "admin.maker-checker.policy":
      return "MAKER_CHECKER_POLICY_CHANGED";
    case "identity.mapping.sync":
      return "IDENTITY_MAPPING_SYNCED";
    case "admin.master-key.rotate":
      return "MASTER_KEY_ROTATED";
    case "admin.master-key.retire":
      return "MASTER_KEY_RETIRED";
    case "admin.master-key.verify":
      return "MASTER_KEY_VERIFIED";
    default:
      break;
  }
  if (a.startsWith("mfa.verify.")) return ok(e) ? "MFA_VERIFIED" : "MFA_VERIFY_FAILED";
  if (a.startsWith("mfa.enroll.")) return ok(e) ? "MFA_ENROLLED" : "MFA_ENROLL_FAILED";
  if (a.startsWith("admin.notification-providers.")) return "NOTIFICATION_PROVIDER_CHANGED";
  if (a === "admin.captcha-sites.on-suspended") return "CAPTCHA_BYPASS_CHANGED";
  if (a === "admin.captcha-sites.gateway-secret") return "CAPTCHA_GATEWAY_SECRET_CHANGED";
  if (a === "admin.captcha-sites.clear-client-data") return "CAPTCHA_CLIENT_DATA_CLEARED";
  if (a === "admin.captcha-sites.export-events") return "CAPTCHA_EVENTS_EXPORTED";
  if (a === "admin.email-rules.import") return "EMAIL_RULES_IMPORTED";
  if (a === "admin.email-rules.flows-update") return "EMAIL_RULES_FLOWS_CHANGED";
  if (a.startsWith("admin.email-rulesets.")) return "EMAIL_RULESET_CHANGED";
  if (a.startsWith("admin.email-rules.")) return "EMAIL_RULES_CHANGED";
  if (a.startsWith("admin.")) {
    const verb = a.split(".").at(-1) ?? "";
    if (verb === "create" || verb === "add") return "CONFIG_CREATED";
    if (verb === "delete" || verb === "remove") return "CONFIG_DELETED";
    if (verb === "restore") return "CONFIG_RESTORED";
    return "CONFIG_UPDATED";
  }
  return "OTHER_EVENT";
}

/**
 * Detalle derivado de los campos existentes del evento, filtrado por el esquema del código (lo que
 * no tiene lugar o no es seguro se omite). Nunca incluye texto libre: solo ids y códigos.
 */
export function deriveDetail(code: AuditCode, e: ClassifiableEvent): AuditDetail {
  const schema: Readonly<Record<string, DetailKind>> = AUDIT_CODES[code].detail;
  const out: Record<string, AuditDetailValue> = {};
  const put = (key: string, value: AuditDetailValue | undefined): void => {
    if (value === undefined || schema[key] === undefined) return;
    if (typeof value === "string" && !SAFE.test(value)) return;
    out[key] = value;
  };
  const colon = e.resource?.indexOf(":") ?? -1;
  const resourceType = colon > 0 ? safe(e.resource?.slice(0, colon)) : undefined;
  const resourceId = colon > 0 ? safe(e.resource?.slice(colon + 1)) : undefined;
  const parts = e.action.split(".");
  put("reason", safe(e.reason));
  put("origin", safe(e.origin));
  put("clientId", resourceType === "client" ? resourceId : undefined);
  put("resourceId", resourceId);
  put(
    "ok",
    [
      "AUDIT_CHAIN_VERIFIED",
      "CREDENTIALS_VERIFIED",
      "NOTIFICATION_PROVIDER_TESTED",
      "MASTER_KEY_VERIFIED",
    ].includes(code)
      ? ok(e)
      : undefined,
  );
  if (code.startsWith("CONFIG_")) {
    put("resource", parts.length > 2 ? parts[1] : resourceType);
    put("verb", parts.slice(2).join(".") || parts[1]);
    if (resourceId !== undefined) put("resourceId", resourceId);
  }
  if (code === "NOTIFICATION_PROVIDER_CHANGED") put("verb", parts.at(-1));
  if (code === "EMAIL_RULESET_CHANGED" || code === "EMAIL_RULES_CHANGED") {
    put("verb", parts.slice(2).join("."));
  }
  if (code.startsWith("MFA_")) put("method", parts.at(-1));
  if (code === "OTHER_EVENT") put("action", safe(e.action));
  return out;
}

// ---------------------------------------------------------------- texto legible (i18n)

function fill(template: string, detail: AuditDetail | null): string {
  return template.replace(/\{\{(\w+)\}\}/g, (_m, key: string) => {
    const v = detail?.[key];
    return v === undefined ? "" : String(v);
  });
}

export const resolveLocale = (lang: string | undefined): AuditLocale => {
  const base = lang?.toLowerCase().slice(0, 2);
  return AUDIT_LOCALES.find((l) => l === base) ?? DEFAULT_AUDIT_LOCALE;
};

/** Nombre y descripción legibles de un evento, en el idioma pedido. */
export function describeAuditEvent(
  code: AuditCode,
  locale: AuditLocale,
  detail: AuditDetail | null,
): { readonly name: string; readonly description: string } {
  const spec = AUDIT_CODES[code];
  const name = locale === "pt" ? AUDIT_TEXTS_PT[code].name : spec.name[locale];
  const template = locale === "pt" ? AUDIT_TEXTS_PT[code].description : spec.description[locale];
  return {
    name,
    description: fill(template, detail)
      .replace(/\s+\(\)/g, "")
      .replace(/\s{2,}/g, " ")
      .trim(),
  };
}
