// Selector de eventos de un webhook: casillas del catálogo CERRADO que publica el servidor (así la
// pantalla no se desalinea) en vez de texto libre. Los nombres salen del catálogo i18n; un tipo
// nuevo sin traducción se muestra con su código. Las casillas son `name="events"` del formulario.
import { useEffect, useState } from "react";
import { webhookCatalog, type WebhookCatalog } from "../api/models";
import { tenantPath } from "../api/http";
import { Check } from "../components/ui";
import { InfoTip } from "../components/InfoTip";
import { useI18n } from "../i18n/I18nProvider";
import type { MessageKey, Translate } from "../i18n";
import { useSession } from "../state/session";

const EVENT_KEYS: Readonly<Record<string, MessageKey>> = {
  "user.created": "webhookEvent.user.created",
  "user.updated": "webhookEvent.user.updated",
  "user.deleted": "webhookEvent.user.deleted",
  "user.restored": "webhookEvent.user.restored",
  "user.locked": "webhookEvent.user.locked",
  "user.unlocked": "webhookEvent.user.unlocked",
  "user.email_verified": "webhookEvent.user.email_verified",
  "user.password_changed": "webhookEvent.user.password_changed",
  "user.mfa_enrolled": "webhookEvent.user.mfa_enrolled",
  "user.mfa_removed": "webhookEvent.user.mfa_removed",
  "user.disabled": "webhookEvent.user.disabled",
  "user.enabled": "webhookEvent.user.enabled",
  "role.changed": "webhookEvent.role.changed",
  "role.*": "webhookEvent.role.*",
  "membership.changed": "webhookEvent.membership.changed",
  "membership.*": "webhookEvent.membership.*",
  "user.roles_changed": "webhookEvent.user.roles_changed",
  "consent.accepted": "webhookEvent.consent.accepted",
  "session.revoked": "webhookEvent.session.revoked",
  "user.*": "webhookEvent.user.*",
  "webhook.test": "webhookEvent.webhook.test",
};

/** Nombre legible de un evento (cae al código si no hay traducción). */
export function eventLabel(t: Translate, type: string): string {
  const key = EVENT_KEYS[type];
  return key === undefined ? type : t(key);
}

/** Carga el catálogo cerrado de eventos: `undefined` cargando, `null` si no se pudo. */
export function useWebhookCatalog(): WebhookCatalog | null | undefined {
  const { api, tenantId } = useSession();
  const [catalog, setCatalog] = useState<WebhookCatalog | null | undefined>(undefined);
  useEffect(() => {
    let cancelled = false;
    api
      .get(tenantPath(tenantId, "/webhooks/events"), webhookCatalog)
      .then((c) => {
        if (!cancelled) setCatalog(c);
      })
      .catch(() => {
        if (!cancelled) setCatalog(null);
      });
    return () => {
      cancelled = true;
    };
  }, [api, tenantId]);
  return catalog;
}

export function WebhookEventPicker(props: { readonly catalog: WebhookCatalog | null | undefined }) {
  const { t } = useI18n();
  const catalog = props.catalog;
  return (
    <fieldset className="gd-fieldset">
      <legend>
        {t("webhooks.eventsField")}
        <InfoTip label={t("webhooks.eventsField")} text={t("help.webhooks.events")} />
      </legend>
      <p className="gd-hint">{t("webhooks.eventsHint")}</p>
      {catalog === null && <p role="alert">{t("webhooks.eventsUnavailable")}</p>}
      {catalog !== null &&
        catalog !== undefined &&
        [...catalog.wildcards, ...catalog.events].map((e) => (
          <Check key={e} name="events" value={e} label={`${eventLabel(t, e)} (${e})`} />
        ))}
    </fieldset>
  );
}
