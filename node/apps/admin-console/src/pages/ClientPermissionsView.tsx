// Permisos asignados a un cliente M2M (20f, solo lectura): lo que llevan sus tokens `client_credentials`,
// agrupado por recurso. Se edita desde la pantalla del recurso (allí vive la asignación).
import { useEffect, useState } from "react";
import {
  clientResourcePermissions,
  type ClientResourcePermissions,
  type OAuthClient,
} from "../api/models";
import { arrayOf } from "../api/parse";
import { Section } from "../components/ui";
import { useI18n } from "../i18n/I18nProvider";
import { useSession } from "../state/session";

export function ClientPermissionsView(props: {
  readonly client: OAuthClient;
  readonly path: string;
}) {
  const { api } = useSession();
  const { t } = useI18n();
  const [rows, setRows] = useState<readonly ClientResourcePermissions[] | undefined>(undefined);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    let cancelled = false;
    api
      .get(`${props.path}/resource-permissions`, arrayOf(clientResourcePermissions))
      .then((found) => {
        if (!cancelled) setRows(found);
      })
      .catch(() => {
        if (!cancelled) setFailed(true);
      });
    return () => {
      cancelled = true;
    };
  }, [api, props.path]);
  return (
    <Section title={t("oauthClients.perms.title", { name: props.client.name })}>
      <p className="gd-hint">{t("oauthClients.perms.hint")}</p>
      {failed && <p role="alert">{t("oauthClients.perms.error")}</p>}
      {rows?.length === 0 && <p>{t("oauthClients.perms.none")}</p>}
      {rows !== undefined && rows.length > 0 && (
        <ul>
          {rows.map((r) => (
            <li key={r.resourceId}>
              <strong>{r.name}</strong> (<code>{r.identifier}</code>):{" "}
              {r.permissions.map((p, i) => (
                <span key={p}>
                  {i > 0 && ", "}
                  <code>{p}</code>
                </span>
              ))}
            </li>
          ))}
        </ul>
      )}
    </Section>
  );
}
