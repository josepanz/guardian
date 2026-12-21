// Definición de los tutoriales guiados. Cada paso apunta a un elemento con `data-tour="<target>"`;
// si ese elemento no está en pantalla (permiso, panel cerrado, lista vacía) el paso se omite.
// Los textos (título y cuerpo) viven en `i18n/groups/help.ts`. Agregar un tour: sumarlo acá, sus
// textos es/en/pt, los `data-tour` en la pantalla y `<Tour id=... />` en ella.
import type { MessageKey } from "../i18n";

export interface TourStep {
  readonly target: string;
  readonly title: MessageKey;
  readonly body: MessageKey;
}

const step = (target: string, key: string): TourStep => ({
  target,
  title: `tour.${key}.title` as MessageKey,
  body: `tour.${key}.body` as MessageKey,
});

export const TOURS = {
  users: [
    step("users-list", "users.list"),
    step("users-export", "users.export"),
    step("users-manage", "users.manage"),
    step("users-create", "users.create"),
  ],
  roles: [
    step("roles-list", "roles.list"),
    step("roles-duplicate", "roles.duplicate"),
    step("roles-export", "roles.export"),
    step("roles-create", "roles.create"),
    step("roles-privileged", "roles.privileged"),
  ],
  clients: [
    step("clients-list", "clients.list"),
    step("clients-export", "clients.export"),
    step("clients-profiles", "clients.profiles"),
    step("clients-create", "clients.create"),
    step("clients-modes", "clients.modes"),
    step("clients-credentials", "clients.credentials"),
  ],
  consumers: [
    step("consumers-list", "consumers.list"),
    step("consumers-sources", "consumers.sources"),
  ],
  "master-keys": [
    step("masterkeys-list", "masterKeys.list"),
    step("masterkeys-rotate", "masterKeys.rotate"),
  ],
  "captcha-list": [
    step("captcha-sites", "captchaList.sites"),
    step("captcha-new", "captchaList.new"),
  ],
  "captcha-config": [
    step("captcha-ladder", "captchaConfig.ladder"),
    step("captcha-pow", "captchaConfig.pow"),
    step("captcha-scoring", "captchaConfig.scoring"),
    step("captcha-widget", "captchaConfig.widget"),
    step("captcha-gateway", "captchaConfig.gateway"),
    step("captcha-riddles", "captchaConfig.riddles"),
    step("captcha-save", "captchaConfig.save"),
  ],
  "captcha-events": [
    step("captcha-events", "captchaEvents.list"),
    step("captcha-events-filters", "captchaEvents.filters"),
  ],
  "captcha-analytics": [
    step("captcha-analytics", "captchaAnalytics.overview"),
    step("captcha-analytics-filters", "captchaAnalytics.filters"),
  ],
  "captcha-integration": [
    step("captcha-integration", "captchaIntegration.snippets"),
    step("captcha-integration-baseurl", "captchaIntegration.baseUrl"),
  ],
  legal: [
    step("legal-list", "legal.list"),
    step("legal-publish", "legal.publish"),
    step("legal-acceptances", "legal.acceptances"),
  ],
  resources: [
    step("resources-list", "resources.list"),
    step("resources-new", "resources.new"),
    step("resources-catalog", "resources.catalog"),
    step("resources-grants", "resources.grants"),
  ],
  "email-rules-list": [
    step("emailrules-list", "emailRulesList.list"),
    step("emailrules-new", "emailRulesList.new"),
  ],
  "email-rules-detail": [
    step("emailrules-detail", "emailRulesDetail.detail"),
    step("emailrules-rules", "emailRulesDetail.rules"),
    step("emailrules-test", "emailRulesDetail.test"),
  ],
  "email-rules-import": [
    step("emailrules-import", "emailRulesImport.import"),
    step("emailrules-export", "emailRulesImport.export"),
  ],
} as const satisfies Readonly<Record<string, readonly TourStep[]>>;

export type TourId = keyof typeof TOURS;
export const TOUR_IDS = Object.keys(TOURS) as readonly TourId[];
