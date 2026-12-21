// Asignación de permisos de un recurso a clientes M2M (20e). Un cliente con `client_credentials` lleva en
// `permissions` solo lo asignado acá, y solo de recursos de su allowlist de audiencias: por eso el selector
// ofrece solo clientes que ya tienen este recurso en su allowlist. No hay permisos directos a usuarios
// (un usuario recibe lo de su rol). Cambiar una asignación exige step-up (lo atiende la sesión).
import { useEffect, useState, type SyntheticEvent } from "react";
import { query, tenantPath } from "../api/http";
import {
  clientGrant,
  oauthClient,
  type ClientGrant,
  type OAuthClient,
  type Resource,
} from "../api/models";
import { arrayOf, page } from "../api/parse";
import { ActionStatus, Check, Section, Select } from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useI18n } from "../i18n/I18nProvider";
import { useSession } from "../state/session";

export function ResourceClientGrants(props: { readonly detail: Resource; readonly base: string }) {
  const { api, can, tenantId } = useSession();
  const { t } = useI18n();
  const action = useAction();
  const { detail, base } = props;
  const [grants, setGrants] = useState<readonly ClientGrant[]>([]);
  const [clients, setClients] = useState<readonly OAuthClient[]>([]);
  const [clientId, setClientId] = useState("");
  const [tick, setTick] = useState(0);
  const canUpdate = can("resources:update");

  useEffect(() => {
    let cancelled = false;
    api
      .get(`${base}/client-grants`, arrayOf(clientGrant))
      .then((g) => {
        if (!cancelled) setGrants(g);
      })
      .catch(() => {
        if (!cancelled) setGrants([]);
      });
    if (can("clients:read")) {
      api
        .get(tenantPath(tenantId, `/clients${query({})}`), page(oauthClient))
        .then((p) => {
          if (!cancelled) setClients(p.items);
        })
        .catch(() => {
          if (!cancelled) setClients([]);
        });
    }
    return () => {
      cancelled = true;
    };
  }, [api, base, can, tenantId, tick]);

  const eligible = clients.filter(
    (c) =>
      c.deletedAt === null &&
      c.grantTypes.includes("client_credentials") &&
      c.audiences.includes(detail.identifier),
  );
  const current = grants.find((g) => g.clientId === clientId)?.permissions ?? [];

  async function save(event: SyntheticEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const keys = new FormData(event.currentTarget)
      .getAll("grant")
      .filter((v): v is string => typeof v === "string");
    const ok = await action.run(async () => {
      await api.put(`${base}/clients/${encodeURIComponent(clientId)}/permissions`, {
        permissions: keys,
      });
    }, t("resources.clientGrantsSaved"));
    if (ok) setTick((n) => n + 1);
  }

  return (
    <Section title={t("resources.clientGrantsTitle")}>
      <p className="gd-hint">{t("resources.clientGrantsHint")}</p>
      <ActionStatus action={action} />
      <ul>
        {grants.length === 0 && <li>{t("resources.noClientGrants")}</li>}
        {grants.map((g) => (
          <li key={g.clientId}>
            <strong>{g.clientName}</strong>: <code>{g.permissions.join(" ")}</code>
          </li>
        ))}
      </ul>
      {canUpdate && eligible.length > 0 && (
        <form
          key={`${clientId}:${current.join(",")}`}
          onSubmit={(e) => {
            void save(e);
          }}
          noValidate
        >
          <Select
            label={t("resources.client")}
            name="client"
            value={clientId}
            onChange={(e) => {
              setClientId(e.target.value);
            }}
            options={[
              { value: "", label: t("resources.chooseClient") },
              ...eligible.map((c) => ({ value: c.id, label: c.name })),
            ]}
          />
          {clientId !== "" && (
            <fieldset className="gd-fieldset">
              <legend>{t("resources.clientPermissions")}</legend>
              {detail.permissions.map((p) => (
                <Check
                  key={p.id}
                  label={p.key}
                  name="grant"
                  value={p.key}
                  defaultChecked={current.includes(p.key)}
                />
              ))}
            </fieldset>
          )}
          <button className="gd-button" type="submit" disabled={action.busy || clientId === ""}>
            {t("resources.saveClientGrants")}
          </button>
        </form>
      )}
      {canUpdate && clients.length > 0 && eligible.length === 0 && (
        <p className="gd-hint">{t("resources.noEligibleClients")}</p>
      )}
    </Section>
  );
}
