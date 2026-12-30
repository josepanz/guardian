// English texts. Typed against `Messages` (the keys of `es.ts`): a missing key fails typecheck.
import type { core, Messages } from "./es";
import { captchaConfig } from "./groups/captcha-config";
import { captchaEscalation } from "./groups/captcha-escalation";
import { captchaGuard } from "./groups/captcha-guard";
import { captchaSite } from "./groups/captcha-site";
import { captchaConsole } from "./groups/captcha-console";
import { branding } from "./groups/branding";
import { identity } from "./groups/identity";
import { emailRules } from "./groups/email-rules";
import { attributes } from "./groups/attributes";
import { legal } from "./groups/legal";
import { resources } from "./groups/resources";
import { help } from "./groups/help";
import { integrations } from "./groups/integrations";
import { security } from "./groups/security";

const coreEn: { readonly [K in keyof typeof core]: string } = {
  "app.name": "Guardian · Console",
  "app.skip": "Skip to main content",
  "app.nav": "Sections",
  "app.logout": "Sign out",
  "app.operatingOn": " · operating on {tenant}",
  "app.notFound": "Not found",
  "app.screenMissing": "This screen does not exist.",
  "app.forbidden": "You do not have permission to view this screen.",
  "app.stepUp.label": "Re-authentication required",
  "app.stepUp.text":
    "This operation requires verifying your identity again (stronger or more recent).",
  "app.stepUp.button": "Verify again",
  "lang.label": "Language",
  "session.title": "Administration console",
  "session.loading": "Loading…",
  "session.failed": "We could not start your session. Please try again.",
  "session.login": "Sign in",
  "err.trace": " (trace {id})",
  "err.invalidReasons": "The data is not valid ({reasons}).",
  "reason.url.format": "the URL is not valid (it must be absolute, with no user info or fragment)",
  "reason.url.scheme": "the URL must be https (http only to localhost and outside production)",
  "reason.url.query": "the URL cannot carry query parameters (?…)",
  "reason.url.host":
    "the host is not in the server's allowed destinations (OUTBOUND_ALLOWED_HOSTS)",
  "reason.url.destination":
    "the destination is not public (localhost, internal network or private IP)",
  "reason.permission.unknown": "the permission “{key}” does not exist in the catalog",
  "reason.permission.format":
    "a permission does not have the resource:action format (for example users:read)",
  "reason.permission.hint":
    "Pick the permissions from the catalog list: a wildcard such as users:* covers every action of the resource.",
  "err.invalid": "The data is not valid.",
  "err.forbidden": "You do not have permission for this operation.",
  "err.notFound": "It does not exist or does not belong to this tenant.",
  "err.conflict": "The operation conflicts with the current state.",
  "err.rateLimited": "Too many attempts. Please wait a moment.",
  "err.generic": "We could not complete the operation.",
  "route.home": "Home",
  "route.tenants": "Tenants",
  "route.users": "Users",
  "route.roles": "Roles",
  "route.clients": "Clients",
  "route.oauth-clients": "OAuth clients",
  "route.trusted-issuers": "Trusted issuers",
  "route.webhooks": "Webhooks",
  "route.email-rules": "Email rules",
  "route.consumers": "Consumers",
  "route.sources": "Identities",
  "route.captcha": "Captcha",
  "route.login-policy": "Login policy",
  "route.providers": "Notifications",
  "route.master-keys": "Master keys",
  "route.signing-keys": "Signing keys",
  "route.maintenance": "Maintenance",
  "route.branding": "Branding",
  "route.audit": "Audit",
  "route.data-audit": "Data audit",
  "route.approvals": "Approvals",
  "common.loading": "Loading…",
  "common.empty": "No records.",
  "common.more": "Load more",
  "common.confirm": "Confirm",
  "common.confirmGroup": "Confirm: {label}",
  "common.cancel": "Cancel",
  "common.save": "Save",
  "common.create": "Create",
  "common.delete": "Delete",
  "common.edit": "Edit",
  "common.none": "—",
  "common.secret.once": "Copy it now: it will not be shown again.",
  "common.secret.copied": "Copied",
  "common.secret.copy": "Copy {label}",
  "common.secret.done": "I have saved it",
  "common.deleted": "deleted",
  "common.includeDeleted": "Include deleted",
  "common.restore": "Restore {name}",
  "common.deactivate": "Deactivate {name}",
  "common.activate": "Activate {name}",
  "home.session": "Your session",
  "home.account": "Account",
  "home.homeTenant": "Home tenant",
  "home.operatingOn": "Operating on",
  "home.acr": "Authentication level",
  "home.noAcr": "no data",
  "home.permissions": "Permissions",
  "home.permissionsHint":
    "Permissions only guide what you see: the server authorizes every operation.",
  "home.permissionsGranted": "Granted permissions",
};

export const en: Messages = {
  ...coreEn,
  ...branding.en,
  ...identity.en,
  ...integrations.en,
  ...security.en,
  ...captchaConfig.en,
  ...captchaSite.en,
  ...captchaGuard.en,
  ...captchaEscalation.en,
  ...captchaConsole.en,
  ...emailRules.en,
  ...resources.en,
  ...legal.en,
  ...attributes.en,
  ...help.en,
};
