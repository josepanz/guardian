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

/**
 * Recursos activos del tenant. `ready` es `true` cuando ya se sabe la lista (o no hay permiso para
 * leerla: entonces queda vacía y las audiencias se escriben a mano).
 */
export function useActiveResources(): {
  readonly items: readonly Resource[];
  readonly ready: boolean;
} {
  const { api, can, tenantId } = useSession();
  const [items, setItems] = useState<readonly Resource[]>([]);
  const [loaded, setLoaded] = useState(false);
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
      })
      .finally(() => {
        if (!cancelled) setLoaded(true);
      });
    return () => {
      cancelled = true;
    };
  }, [api, allowed, tenantId]);
  return { items, ready: !allowed || loaded };
}

/** Casillas con los recursos; `selected` = audiencias ya concedidas (edición de un cliente existente). */
export function ResourceChecks(props: {
  readonly items: readonly Resource[];
  readonly selected?: readonly string[];
}) {
  const { t } = useI18n();
  if (props.items.length === 0) return null;
  return (
    <fieldset className="gd-fieldset">
      <legend>{t("oauthClients.resourcesAllow")}</legend>
      <p className="gd-hint">{t("oauthClients.resourcesAllowHint")}</p>
      {props.items.map((r) => (
        <Check
          key={r.id}
          label={`${r.name} (${r.identifier})`}
          name={RESOURCE_ALLOW_FIELD}
          value={r.identifier}
          defaultChecked={props.selected?.includes(r.identifier) ?? false}
        />
      ))}
    </fieldset>
  );
}

export function ResourceAllowlist() {
  const { items } = useActiveResources();
  return <ResourceChecks items={items} />;
}
