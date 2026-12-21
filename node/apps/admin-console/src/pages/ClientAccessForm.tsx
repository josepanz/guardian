// Acceso de un cliente OAuth EXISTENTE (20e): allowlist de recursos (audiencias que puede pedir como
// `resource`) y, en apps nativas, la marca de cliente propio de confianza (19b). Los dos viajan por el
// PATCH del cliente (permiso `clients:update`, step-up; el servidor valida y audita cada cambio:
// `CLIENT_RESOURCE_ALLOWLIST_CHANGED` y `CLIENT_TRUSTED_FIRST_PARTY_CHANGED`). Lo tildado son recursos
// registrados; las audiencias sin recurso registrado se conservan en el cuadro de texto.
import { type SyntheticEvent } from "react";
import { checked, lines } from "../api/forms";
import { oauthClient, type OAuthClient } from "../api/models";
import { ActionStatus, Area, Check, Section } from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useI18n } from "../i18n/I18nProvider";
import { useSession } from "../state/session";
import { RESOURCE_ALLOW_FIELD, ResourceChecks, useActiveResources } from "./ResourceAllowlist";

export function ClientAccessForm(props: {
  readonly client: OAuthClient;
  readonly path: string;
  readonly onChange: (c: OAuthClient) => void;
}) {
  const { api } = useSession();
  const { t } = useI18n();
  const { client } = props;
  const { items, ready } = useActiveResources();
  const action = useAction();
  if (!ready) return null;
  const registered = new Set(items.map((r) => r.identifier));
  const native = client.applicationType === "native";

  async function save(event: SyntheticEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const body = {
      audiences: [
        ...new Set([...lines(data, "audiences"), ...checked(data, RESOURCE_ALLOW_FIELD)]),
      ],
      ...(native ? { trustedFirstParty: data.get("trusted") === "on" } : {}),
    };
    await action.run(async () => {
      const res = await api.patch(props.path, body);
      const next = oauthClient(res.body);
      if (next !== undefined) props.onChange(next);
    }, t("oauthClients.access.saved"));
  }

  return (
    <Section title={t("oauthClients.access.title", { name: client.name })}>
      <ActionStatus action={action} />
      <form
        onSubmit={(e) => {
          void save(e);
        }}
        noValidate
      >
        <ResourceChecks items={items} selected={client.audiences} />
        <Area
          label={t("oauthClients.access.extra")}
          name="audiences"
          rows={3}
          defaultValue={client.audiences.filter((a) => !registered.has(a)).join("\n")}
        />
        {native && (
          <Check
            label={t("oauthClients.trusted")}
            name="trusted"
            help={t("help.oauth.trusted")}
            defaultChecked={client.trustedFirstParty}
          />
        )}
        <button className="gd-button" type="submit" disabled={action.busy}>
          {t("oauthClients.access.save")}
        </button>
      </form>
    </Section>
  );
}
