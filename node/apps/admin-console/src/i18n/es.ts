// Textos en español (idioma por defecto). Las claves son el contrato con `en.ts` y `pt.ts`: el tipo
// `Messages` obliga a que ambos tengan exactamente las mismas. Los textos de cada grupo de
// pantallas viven en `groups/*.ts` (cada grupo declara es/en/pt juntos, con su propio prefijo).
import { captchaConfig } from "./groups/captcha-config";
import { captchaEscalation } from "./groups/captcha-escalation";
import { captchaGuard } from "./groups/captcha-guard";
import { captchaSite } from "./groups/captcha-site";
import { captchaConsole } from "./groups/captcha-console";
import { attributes } from "./groups/attributes";
import { branding } from "./groups/branding";
import { identity } from "./groups/identity";
import { emailRules } from "./groups/email-rules";
import { legal } from "./groups/legal";
import { resources } from "./groups/resources";
import { help } from "./groups/help";
import { integrations } from "./groups/integrations";
import { security } from "./groups/security";

export const core = {
  // Marco
  "app.name": "Guardian · Consola",
  "app.skip": "Ir al contenido principal",
  "app.nav": "Secciones",
  "app.logout": "Cerrar sesión",
  "app.operatingOn": " · operando sobre {tenant}",
  "app.notFound": "No encontrado",
  "app.screenMissing": "La pantalla no existe.",
  "app.forbidden": "No tenés permiso para ver esta pantalla.",
  "app.stepUp.label": "Reautenticación requerida",
  "app.stepUp.text":
    "Esta operación requiere verificar tu identidad otra vez (más fuerte o más reciente).",
  "app.stepUp.button": "Verificar de nuevo",
  "lang.label": "Idioma",
  // Sesión
  "session.title": "Consola de administración",
  "session.loading": "Cargando…",
  "session.failed": "No pudimos iniciar tu sesión. Intentá de nuevo.",
  "session.login": "Iniciar sesión",
  // Errores por estado HTTP
  "err.trace": " (traza {id})",
  "err.invalidReasons": "Los datos no son válidos ({reasons}).",
  "reason.url.format": "la URL no es válida (debe ser absoluta, sin usuario ni fragmento)",
  "reason.url.scheme": "la URL debe ser https (http solo hacia localhost y fuera de producción)",
  "reason.url.query": "la URL no puede llevar parámetros (?…)",
  "reason.url.host":
    "el host no está en la lista de destinos permitidos del servidor (OUTBOUND_ALLOWED_HOSTS)",
  "reason.url.destination": "el destino no es público (localhost, red interna o IP privada)",
  "reason.permission.unknown": "el permiso «{key}» no existe en el catálogo",
  "reason.permission.format":
    "un permiso no tiene el formato recurso:acción (por ejemplo users:read)",
  "reason.permission.hint":
    "Elegí los permisos de la lista del catálogo: un comodín como users:* cubre todas las acciones del recurso.",
  "err.invalid": "Los datos no son válidos.",
  "err.forbidden": "No tenés permiso para esta operación.",
  "err.notFound": "No existe o no es de este tenant.",
  "err.conflict": "La operación entra en conflicto con el estado actual.",
  "err.rateLimited": "Demasiados intentos. Esperá un momento.",
  "err.generic": "No pudimos completar la operación.",
  // Títulos de pantalla (menú y encabezado)
  "route.home": "Inicio",
  "route.tenants": "Tenants",
  "route.users": "Usuarios",
  "route.roles": "Roles",
  "route.clients": "Clients",
  "route.oauth-clients": "Clientes OAuth",
  "route.trusted-issuers": "Emisores de confianza",
  "route.webhooks": "Webhooks",
  "route.email-rules": "Reglas de email",
  "route.consumers": "Consumers",
  "route.sources": "Identidades",
  "route.captcha": "Captcha",
  "route.login-policy": "Política de login",
  "route.providers": "Notificaciones",
  "route.master-keys": "Master keys",
  "route.signing-keys": "Claves de firma",
  "route.maintenance": "Mantenimiento",
  "route.branding": "Branding",
  "route.audit": "Auditoría",
  "route.data-audit": "Auditoría de datos",
  "route.approvals": "Aprobaciones",
  // Piezas compartidas
  "common.loading": "Cargando…",
  "common.empty": "No hay registros.",
  "common.more": "Cargar más",
  "common.confirm": "Confirmar",
  "common.confirmGroup": "Confirmar: {label}",
  "common.cancel": "Cancelar",
  "common.save": "Guardar",
  "common.create": "Crear",
  "common.delete": "Eliminar",
  "common.edit": "Editar",
  "common.none": "—",
  "common.secret.once": "Copialo ahora: no se vuelve a mostrar.",
  "common.secret.copied": "Copiado",
  "common.secret.copy": "Copiar {label}",
  "common.secret.done": "Ya lo guardé",
  "common.deleted": "eliminado",
  "common.includeDeleted": "Incluir eliminados",
  "common.restore": "Restaurar {name}",
  "common.deactivate": "Inactivar {name}",
  "common.activate": "Activar {name}",
  // Inicio
  "home.session": "Tu sesión",
  "home.account": "Cuenta",
  "home.homeTenant": "Tenant de origen",
  "home.operatingOn": "Operando sobre",
  "home.acr": "Nivel de autenticación",
  "home.noAcr": "sin dato",
  "home.permissions": "Permisos",
  "home.permissionsHint":
    "Los permisos solo guían qué ves: cada operación la autoriza el servidor.",
  "home.permissionsGranted": "Permisos concedidos",
} as const;

export const es = {
  ...core,
  ...branding.es,
  ...identity.es,
  ...integrations.es,
  ...security.es,
  ...captchaConfig.es,
  ...captchaSite.es,
  ...captchaGuard.es,
  ...captchaEscalation.es,
  ...captchaConsole.es,
  ...emailRules.es,
  ...resources.es,
  ...legal.es,
  ...attributes.es,
  ...help.es,
} as const;

export type MessageKey = keyof typeof es;
export type Messages = Readonly<Record<MessageKey, string>>;
