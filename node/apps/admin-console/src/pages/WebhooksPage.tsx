// Webhooks salientes del tenant. La clave de firma (GRS-1) la deriva el servidor: se muestra UNA vez al
// crear, al rotar el secreto y al restaurar (el restore rota la clave); ninguna lectura la devuelve. La
// URL es https y su host debe estar en la allowlist de salida del servidor. Crear y rotar exige step-up.
import { useState, type SyntheticEvent } from "react";
import { checked, text } from "../api/forms";
import { signingKeyOnce, webhook } from "../api/models";
import { page, record } from "../api/parse";
import { query, tenantPath } from "../api/http";
import {
  ActionStatus,
  ConfirmButton,
  DataTable,
  Field,
  IncludeDeletedToggle,
  LifecycleActions,
  Section,
  SecretOnce,
  StateBadge,
} from "../components/ui";
import { useI18n } from "../i18n/I18nProvider";
import { useAction } from "../hooks/useAction";
import { useList } from "../hooks/useList";
import { useSession } from "../state/session";
import { WebhookDeliveries } from "./WebhookDeliveries";
import { WebhookEventPicker, eventLabel, useWebhookCatalog } from "./WebhookEventPicker";

interface Once {
  readonly title: string;
  readonly kid: string;
  readonly key: string;
}

export function WebhooksPage() {
  const { api, can, tenantId, operatingTenant } = useSession();
  const { t, when } = useI18n();
  const [withDeleted, setWithDeleted] = useState(false);
  const list = useList(
    (c) =>
      api.get(
        tenantPath(tenantId, `/webhooks${query({ cursor: c, includeDeleted: withDeleted })}`),
        page(webhook),
      ),
    `webhooks:${tenantId}:${String(withDeleted)}`,
  );
  const [once, setOnce] = useState<Once | undefined>(undefined);
  const catalog = useWebhookCatalog();
  const [openId, setOpenId] = useState<string | undefined>(undefined);
  const action = useAction();
  const base = (id: string): string => tenantPath(tenantId, `/webhooks/${encodeURIComponent(id)}`);
  const reload = (): void => {
    list.reload();
  };
  const showKey = (title: string, body: unknown): void => {
    const key = signingKeyOnce(record(body)?.signingKey);
    if (key !== undefined) setOnce({ title, ...key });
  };

  async function create(event: SyntheticEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const ok = await action.run(async () => {
      const res = await api.post(tenantPath(tenantId, "/webhooks"), {
        name: text(data, "name"),
        url: text(data, "url"),
        events: checked(data, "events"),
      });
      showKey(t("webhooks.signingKeyTitle"), res.body);
    }, t("webhooks.created"));
    if (ok) {
      form.reset();
      reload();
    }
  }

  return (
    <>
      <ActionStatus action={action} />
      {once !== undefined && (
        <SecretOnce
          title={once.title}
          secrets={[
            { label: "kid", value: once.kid },
            { label: t("webhooks.keyLabel"), value: once.key },
          ]}
          onDismiss={() => {
            setOnce(undefined);
          }}
        />
      )}
      <Section title={t("route.webhooks")}>
        <IncludeDeletedToggle checked={withDeleted} onChange={setWithDeleted} />
        <DataTable
          caption={t("webhooks.caption", { tenant: operatingTenant.name })}
          list={list}
          rowKey={(w) => w.id}
          columns={[
            { header: t("integ.name"), cell: (w) => w.name },
            { header: "URL", cell: (w) => <code>{w.url}</code> },
            {
              header: t("webhooks.events"),
              cell: (w) => w.events.map((e) => eventLabel(t, e)).join(", "),
            },
            {
              header: t("integ.status"),
              cell: (w) => <StateBadge status={w.status} deletedAt={w.deletedAt} />,
            },
            {
              header: t("webhooks.key"),
              cell: (w) => t("webhooks.generation", { n: w.secretGeneration }),
            },
            {
              header: t("webhooks.lastDelivery"),
              cell: (w) =>
                w.lastDeliveryAt === null
                  ? t("common.none")
                  : `${when(w.lastDeliveryAt)} (${String(w.lastStatus ?? 0)})`,
            },
            {
              header: t("integ.actions"),
              cell: (w) => (
                <span className="gd-row-actions">
                  <LifecycleActions
                    name={w.name}
                    status={w.status}
                    deletedAt={w.deletedAt}
                    inactive="disabled"
                    canUpdate={can("webhooks:update")}
                    busy={action.busy}
                    onStatus={(status) => {
                      void action
                        .run(
                          async () => {
                            await api.patch(`${base(w.id)}/status`, { status });
                          },
                          status === "active" ? t("webhooks.activated") : t("webhooks.deactivated"),
                        )
                        .then(reload);
                    }}
                    onRestore={() => {
                      void action
                        .run(async () => {
                          const res = await api.post(`${base(w.id)}/restore`);
                          showKey(t("webhooks.signingKeyNewRestore"), res.body);
                        }, t("webhooks.restored"))
                        .then(reload);
                    }}
                  />
                  {w.deletedAt === null && w.status === "active" && can("webhooks:update") && (
                    <button
                      type="button"
                      className="gd-button gd-button--secondary"
                      disabled={action.busy}
                      onClick={() => {
                        void action
                          .run(async () => {
                            await api.patch(`${base(w.id)}/status`, { status: "paused" });
                          }, t("webhooks.paused"))
                          .then(reload);
                      }}
                    >
                      {t("webhooks.pause", { name: w.name })}
                    </button>
                  )}
                  {w.deletedAt === null && (
                    <button
                      type="button"
                      className="gd-button gd-button--secondary"
                      onClick={() => {
                        setOpenId(openId === w.id ? undefined : w.id);
                      }}
                    >
                      {t("webhooks.viewDeliveries", { name: w.name })}
                    </button>
                  )}
                  {w.deletedAt === null && w.status === "active" && can("webhooks:update") && (
                    <button
                      type="button"
                      className="gd-button gd-button--secondary"
                      disabled={action.busy}
                      onClick={() => {
                        void action
                          .run(async () => {
                            await api.post(`${base(w.id)}/test`);
                          }, t("webhooks.testSent"))
                          .then(reload);
                      }}
                    >
                      {t("webhooks.test", { name: w.name })}
                    </button>
                  )}
                  {w.deletedAt === null && can("webhooks:update") && (
                    <ConfirmButton
                      label={t("webhooks.rotateLabel", { name: w.name })}
                      confirmLabel={t("webhooks.rotateConfirm")}
                      onConfirm={() => {
                        void action
                          .run(async () => {
                            const res = await api.post(`${base(w.id)}/rotate-secret`);
                            showKey(t("webhooks.signingKeyNew"), res.body);
                          }, t("webhooks.rotated"))
                          .then(reload);
                      }}
                    />
                  )}
                  {w.deletedAt === null && can("webhooks:delete") && (
                    <ConfirmButton
                      label={t("webhooks.deleteLabel", { name: w.name })}
                      onConfirm={() => {
                        void action
                          .run(async () => {
                            await api.delete(base(w.id));
                          }, t("webhooks.deleted"))
                          .then(reload);
                      }}
                    />
                  )}
                </span>
              ),
            },
          ]}
        />
      </Section>
      {openId !== undefined &&
        list.items
          .filter((w) => w.id === openId)
          .map((w) => (
            <WebhookDeliveries
              key={w.id}
              webhook={w}
              eventTypes={[...(catalog?.events ?? []), "webhook.test"]}
              onClose={() => {
                setOpenId(undefined);
              }}
            />
          ))}
      {can("webhooks:create") && (
        <Section title={t("webhooks.new")}>
          <form
            onSubmit={(e) => {
              void create(e);
            }}
            noValidate
          >
            <Field label={t("webhooks.name")} name="name" maxLength={120} required />
            <Field
              label={t("webhooks.url")}
              name="url"
              type="url"
              hint={t("webhooks.urlHint")}
              required
            />
            <WebhookEventPicker catalog={catalog} />
            <button className="gd-button" type="submit" disabled={action.busy}>
              {t("webhooks.createButton")}
            </button>
          </form>
        </Section>
      )}
    </>
  );
}
