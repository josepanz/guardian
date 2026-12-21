// Allowlist de recursos (APIs) de un cliente OAuth: casillas con los recursos registrados del tenant.
// Lo tildado se suma a `audiences` del cliente (el servidor ya rechaza con invalid_target un
// `resource` que no esté ahí). Si no hay permiso para leer recursos o la carga falla, no se muestra
// nada y las audiencias se siguen escribiendo a mano.
import { useEffect, useState } from "react";
import { query, tenantPath } from "../api/http";
import { resource, type Resource } from "../api/models";
import { page } from "../api/parse";
import { Check } from "../components/ui";
import { useI18n } from "../i18n/I18nProvider";
import { useSession } from "../state/session";

export const RESOURCE_ALLOW_FIELD = "resourceAudiences";

export function ResourceAllowlist() {
  const { api, can, tenantId } = useSession();
  const { t } = useI18n();
  const [items, setItems] = useState<readonly Resource[]>([]);
  const allowed = can("resources:read");
  useEffect(() => {
    if (!allowed) return;
    let cancelled = false;
    api
      .get(tenantPath(tenantId, `/resources${query({})}`), page(resource))
      .then((p) => {
        if (!cancelled) setItems(p.items.filter((r) => r.status === "active"));
      })
      .catch(() => {
        if (!cancelled) setItems([]);
      });
    return () => {
      cancelled = true;
    };
  }, [api, allowed, tenantId]);
  if (items.length === 0) return null;
  return (
    <fieldset className="gd-fieldset">
      <legend>{t("oauthClients.resourcesAllow")}</legend>
      <p className="gd-hint">{t("oauthClients.resourcesAllowHint")}</p>
      {items.map((r) => (
        <Check
          key={r.id}
          label={`${r.name} (${r.identifier})`}
          name={RESOURCE_ALLOW_FIELD}
          value={r.identifier}
        />
      ))}
    </fieldset>
  );
}
