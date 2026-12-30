// Clients de API (modos basic, api_key, client_credentials y firmado) y sus credenciales. Los
// secretos (`gcs1_...` y API keys GAK-1) llegan en la respuesta de alta, regeneración o rotación y
// se muestran UNA sola vez (`SecretOnce`): viven en el estado de esta pantalla y no se guardan en
// ningún lado. Rotar con gracia deja válida la credencial anterior hasta `graceUntil`.
import { useState, type SyntheticEvent } from "react";
import { items, page } from "../api/parse";
import {
  apiClient,
  clientProfile,
  consumer,
  credential,
  issuedSecrets,
  type ApiClient,
  type Credential,
  type IssuedSecrets,
} from "../api/models";
import { query, tenantPath } from "../api/http";
import {
  ActionStatus,
  Check,
  ConfirmButton,
  DataTable,
  Field,
  IncludeDeletedToggle,
  LifecycleActions,
  SecretOnce,
  Section,
  Select,
  stateLabel,
  StateBadge,
} from "../components/ui";
import { ExportCsvButton } from "../components/ExportCsvButton";
import { InfoTip } from "../components/InfoTip";
import { useAction } from "../hooks/useAction";
import { useList } from "../hooks/useList";
import { useI18n } from "../i18n/I18nProvider";
import type { Translate } from "../i18n";
import { useSession } from "../state/session";
import { Tour } from "../tour/Tour";

const MODES = ["basic", "api_key", "client_credentials", "signed"] as const;

const splitList = (raw: string): string[] =>
  raw
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter((s) => s !== "");

function secretsList(t: Translate, issued: IssuedSecrets): { label: string; value: string }[] {
  return [
    ...(issued.secret === undefined
      ? []
      : [{ label: t("clients.secretLabel"), value: issued.secret }]),
    ...(issued.apiKey === undefined
      ? []
      : [{ label: t("clients.apiKeyLabel"), value: issued.apiKey }]),
  ];
}

export function ClientsPage() {
  const { api, can, tenantId, operatingTenant } = useSession();
  const { t, when } = useI18n();
  const [withDeleted, setWithDeleted] = useState(false);
  const fetchClients = (c: string | undefined) =>
    api.get(
      tenantPath(tenantId, `/api-clients${query({ cursor: c, includeDeleted: withDeleted })}`),
      page(apiClient),
    );
  const clients = useList(fetchClients, `clients:${tenantId}:${String(withDeleted)}`);
  const consumers = useList(
    (c) =>
      api.get(
        tenantPath(
          tenantId,
          `/consumers${c === undefined ? "" : `?cursor=${encodeURIComponent(c)}`}`,
        ),
        page(consumer),
      ),
    `consumers:${tenantId}`,
  );
  const profiles = useList(
    (c) =>
      api.get(
        tenantPath(
          tenantId,
          `/client-profiles${query({ cursor: c, includeDeleted: withDeleted })}`,
        ),
        page(clientProfile),
      ),
    `profiles:${tenantId}:${String(withDeleted)}`,
  );
  const lifecycle = useAction();
  const [selected, setSelected] = useState<ApiClient | undefined>(undefined);
  const [secrets, setSecrets] = useState<
    { title: string; list: { label: string; value: string }[] } | undefined
  >(undefined);
  const create = useAction();

  async function submitCreate(event: SyntheticEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const name = data.get("name");
    const consumerId = data.get("consumer");
    const profileId = data.get("profile");
    const scopes = data.get("scopes");
    const expiresAt = data.get("expiresAt");
    if (typeof name !== "string" || typeof consumerId !== "string" || consumerId === "") return;
    const modes = MODES.filter((m) => data.get(`mode-${m}`) === "on");
    const ok = await create.run(async () => {
      const res = await api.post(tenantPath(tenantId, "/api-clients"), {
        name: name.trim(),
        consumerId,
        ...(typeof profileId === "string" && profileId !== "" ? { profileId } : {}),
        ...(modes.length > 0 ? { allowedAuthModes: modes } : {}),
        ...(typeof scopes === "string" && splitList(scopes).length > 0
          ? { scopes: splitList(scopes) }
          : {}),
        ...(typeof expiresAt === "string" && expiresAt !== ""
          ? { expiresAt: new Date(expiresAt).toISOString() }
          : {}),
      });
      const issued = secretsList(t, issuedSecrets(res.body));
      if (issued.length > 0)
        setSecrets({ title: t("clients.credentialsOf", { name: name.trim() }), list: issued });
    }, t("clients.created"));
    if (ok) {
      form.reset();
      clients.reload();
    }
  }

  return (
    <>
      {secrets !== undefined && (
        <SecretOnce
          title={secrets.title}
          secrets={secrets.list}
          onDismiss={() => {
            setSecrets(undefined);
          }}
        />
      )}
      <Section title={t("route.clients")} tour="clients-list">
        <Tour id="clients" />
        <ActionStatus action={lifecycle} />
        <IncludeDeletedToggle checked={withDeleted} onChange={setWithDeleted} />
        {/* Solo metadatos públicos: nunca secretos, API keys ni hashes de credenciales. */}
        <ExportCsvButton
          tour="clients-export"
          permission="api-clients:read"
          filename="api-clients"
          load={fetchClients}
          columns={[
            { header: t("clients.col.name"), value: (c) => c.name },
            { header: "client_id", value: (c) => c.clientId },
            { header: t("clients.col.modes"), value: (c) => c.allowedAuthModes.join(" ") },
            { header: t("export.col.scopes"), value: (c) => c.scopes.join(" ") },
            { header: t("clients.col.status"), value: (c) => stateLabel(t, c.status, c.deletedAt) },
            { header: t("clients.col.expires"), value: (c) => c.expiresAt },
            { header: t("clients.col.lastUsed"), value: (c) => c.lastUsedAt },
          ]}
        />
        <DataTable
          caption={t("clients.caption", { tenant: operatingTenant.name })}
          list={clients}
          rowKey={(c) => c.id}
          columns={[
            { header: t("clients.col.name"), cell: (c) => c.name },
            { header: "client_id", cell: (c) => <code>{c.clientId}</code> },
            { header: t("clients.col.modes"), cell: (c) => c.allowedAuthModes.join(", ") },
            {
              header: t("clients.col.status"),
              cell: (c) => <StateBadge status={c.status} deletedAt={c.deletedAt} />,
            },
            { header: t("clients.col.expires"), cell: (c) => when(c.expiresAt) },
            { header: t("clients.col.lastUsed"), cell: (c) => when(c.lastUsedAt) },
            {
              header: t("identity.actions"),
              cell: (c) =>
                c.deletedAt === null ? (
                  <button
                    type="button"
                    className="gd-button gd-button--secondary"
                    onClick={() => {
                      setSelected(c);
                    }}
                  >
                    {t("clients.credentialsOf", { name: c.name })}
                  </button>
                ) : (
                  <LifecycleActions
                    name={c.name}
                    status={c.status}
                    deletedAt={c.deletedAt}
                    inactive="suspended"
                    canUpdate={can("api-clients:update")}
                    busy={lifecycle.busy}
                    onStatus={() => undefined}
                    onRestore={() => {
                      void lifecycle
                        .run(async () => {
                          await api.post(
                            tenantPath(
                              tenantId,
                              `/api-clients/${encodeURIComponent(c.id)}/restore`,
                            ),
                          );
                        }, t("clients.restored"))
                        .then(clients.reload);
                    }}
                  />
                ),
            },
          ]}
        />
      </Section>
      <Section title={t("clients.profiles")} tour="clients-profiles">
        <DataTable
          caption={t("clients.profilesCaption", { tenant: operatingTenant.name })}
          list={profiles}
          rowKey={(p) => p.id}
          columns={[
            { header: t("clients.col.name"), cell: (p) => p.name },
            {
              header: t("clients.col.status"),
              cell: (p) => <StateBadge status={p.status} deletedAt={p.deletedAt} />,
            },
            {
              header: t("identity.actions"),
              cell: (p) => (
                <LifecycleActions
                  name={t("clients.profileName", { name: p.name })}
                  status={p.status}
                  deletedAt={p.deletedAt}
                  inactive="disabled"
                  canUpdate={can("client-profiles:update")}
                  busy={lifecycle.busy}
                  onStatus={(status) => {
                    void lifecycle
                      .run(
                        async () => {
                          await api.patch(
                            tenantPath(tenantId, `/client-profiles/${encodeURIComponent(p.id)}`),
                            { status },
                          );
                        },
                        status === "active"
                          ? t("clients.profileActivated")
                          : t("clients.profileDeactivated"),
                      )
                      .then(profiles.reload);
                  }}
                />
              ),
            },
          ]}
        />
      </Section>
      {selected !== undefined && (
        <ClientDetail
          key={selected.id}
          client={selected}
          onSecrets={(title, list) => {
            setSecrets({ title, list });
          }}
          onChanged={(next) => {
            setSelected(next);
            clients.reload();
          }}
          onDeleted={() => {
            setSelected(undefined);
            clients.reload();
            // El detalle se desmonta al borrar: el aviso lo muestra la lista.
            void lifecycle.run(() => Promise.resolve(), t("clients.deleted"));
          }}
        />
      )}
      {can("api-clients:create") && (
        <Section title={t("clients.new")} tour="clients-create">
          <form
            onSubmit={(e) => {
              void submitCreate(e);
            }}
            noValidate
          >
            <Field label={t("clients.nameLabel")} name="name" maxLength={64} required />
            <Select
              label={t("clients.consumer")}
              help={t("help.clients.consumer")}
              name="consumer"
              options={[
                { value: "", label: t("clients.pickConsumer") },
                ...consumers.items.map((c) => ({ value: c.id, label: c.name })),
              ]}
            />
            <Select
              label={t("clients.profile")}
              help={t("help.clients.profile")}
              name="profile"
              options={[
                { value: "", label: t("clients.noProfile") },
                ...profiles.items
                  .filter((p) => p.deletedAt === null)
                  .map((p) => ({ value: p.id, label: p.name })),
              ]}
            />
            <fieldset data-tour="clients-modes">
              <legend>
                {t("clients.authModes")}{" "}
                <InfoTip label={t("clients.authModes")} text={t("help.clients.modes")} />
              </legend>
              {MODES.map((m) => (
                <Check key={m} label={m} name={`mode-${m}`} defaultChecked={m === "api_key"} />
              ))}
            </fieldset>
            <Field label={t("clients.scopesLabel")} name="scopes" help={t("help.clients.scopes")} />
            <Field
              label={t("clients.expiry")}
              name="expiresAt"
              type="datetime-local"
              hint={t("clients.expiryHint")}
              help={t("help.clients.expiry")}
            />
            <ActionStatus action={create} />
            <button className="gd-button" type="submit" disabled={create.busy}>
              {t("clients.createButton")}
            </button>
          </form>
        </Section>
      )}
    </>
  );
}

function ClientDetail(props: {
  readonly client: ApiClient;
  readonly onSecrets: (title: string, list: { label: string; value: string }[]) => void;
  readonly onChanged: (next: ApiClient) => void;
  readonly onDeleted: () => void;
}) {
  const { client } = props;
  const { api, can, tenantId } = useSession();
  const { t, when } = useI18n();
  const base = tenantPath(tenantId, `/api-clients/${encodeURIComponent(client.id)}`);
  const creds = useList(
    () =>
      api.get(`${base}/credentials`, (v) => {
        const parsed = Array.isArray(v) ? items(credential)({ items: v }) : undefined;
        return parsed === undefined ? undefined : { items: parsed, nextCursor: null };
      }),
    `creds:${client.id}`,
  );
  const action = useAction();

  function shown(title: string, body: unknown): string | undefined {
    const list = secretsList(t, issuedSecrets(body));
    if (list.length === 0) return undefined;
    props.onSecrets(title, list);
    return t("clients.issued");
  }

  async function rotate(c: Credential, grace: number): Promise<void> {
    const ok = await action.run(async () => {
      const path =
        c.type === "secret"
          ? `${base}/secret/regenerate`
          : `${base}/credentials/${encodeURIComponent(c.id)}/rotate`;
      const res = await api.post(path, { graceSeconds: grace });
      return shown(t("clients.newCredentialOf", { name: client.name }), res.body);
    }, t("clients.rotated"));
    if (ok) creds.reload();
  }

  async function setStatus(status: "active" | "suspended" | "revoked"): Promise<void> {
    await action.run(async () => {
      const res = await api.post(`${base}/status`, {
        status,
        ...(status === "active" ? {} : { reason: "Cambio desde la consola" }),
      });
      const next = apiClient(res.body);
      if (next !== undefined) props.onChanged(next);
    }, t("clients.statusUpdated"));
  }

  return (
    <Section title={t("clients.credentialsOf", { name: client.name })} tour="clients-credentials">
      <ActionStatus action={action} />
      <p className="gd-hint">
        {t("clients.statusLine", { status: client.status })}
        {client.statusReason !== null && ` (${client.statusReason})`} · {t("clients.scopesPrefix")}{" "}
        {client.scopes.join(", ") || t("clients.noScopes")}
      </p>
      <DataTable
        caption={t("clients.credentialsOf", { name: client.name })}
        list={creds}
        rowKey={(c) => c.id}
        columns={[
          { header: t("clients.col.type"), cell: (c) => c.type },
          { header: t("clients.col.generation"), cell: (c) => c.generation },
          { header: t("clients.col.hint"), cell: (c) => c.hint ?? t("common.none") },
          { header: t("clients.col.status"), cell: (c) => c.status },
          { header: t("clients.col.graceUntil"), cell: (c) => when(c.graceUntil) },
          {
            header: t("identity.actions"),
            cell: (c) =>
              can("api-clients:update") && c.status === "active" && c.type !== "public_key" ? (
                <span className="gd-row-actions">
                  <button
                    type="button"
                    className="gd-button gd-button--secondary"
                    disabled={action.busy}
                    onClick={() => {
                      void rotate(c, 0);
                    }}
                  >
                    {t("clients.rotate", {
                      target: c.type === "secret" ? t("clients.theSecret") : (c.hint ?? c.id),
                    })}
                  </button>
                  {c.type === "api_key" && (
                    <ConfirmButton
                      label={t("clients.revoke", { target: c.hint ?? c.id })}
                      onConfirm={() => {
                        void action
                          .run(async () => {
                            await api.post(
                              `${base}/credentials/${encodeURIComponent(c.id)}/revoke`,
                              { reason: "Revocada desde la consola" },
                            );
                          }, t("clients.revoked"))
                          .then(creds.reload);
                      }}
                    />
                  )}
                </span>
              ) : null,
          },
        ]}
      />
      {can("api-clients:update") && (
        <div className="gd-actions">
          {client.status !== "active" && (
            <button
              className="gd-button"
              type="button"
              disabled={action.busy}
              onClick={() => {
                void setStatus("active");
              }}
            >
              {t("clients.activate")}
            </button>
          )}
          {client.status === "active" && (
            <button
              type="button"
              className="gd-button gd-button--secondary"
              disabled={action.busy}
              onClick={() => {
                void setStatus("suspended");
              }}
            >
              {t("clients.suspend")}
            </button>
          )}
          <button
            type="button"
            className="gd-button gd-button--secondary"
            disabled={action.busy}
            onClick={() => {
              void action
                .run(async () => {
                  const res = await api.post(`${base}/credentials`, { type: "api_key" });
                  return shown(t("clients.newApiKeyOf", { name: client.name }), res.body);
                }, t("clients.added"))
                .then(creds.reload);
            }}
          >
            {t("clients.addApiKey")}
          </button>
        </div>
      )}
      {can("api-clients:delete") && (
        <ConfirmButton
          label={t("clients.deleteClient", { name: client.name })}
          onConfirm={() => {
            void action.run(async () => {
              await api.delete(base);
              props.onDeleted();
            }, t("clients.deleted"));
          }}
        />
      )}
    </Section>
  );
}
