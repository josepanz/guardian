// Proveedores de notificación: cadena efectiva por canal (con el estado del circuito, sin
// credenciales), alta y edición de proveedores en base, prueba de envío y ledger del tenant con el
// destinatario enmascarado. Los secretos son de SOLO ESCRITURA: el formulario los pide en campos
// `password`, se limpian al enviar y la API devuelve únicamente `secretConfigured`; dejarlos vacíos
// al editar conserva el actual. Crear o cambiar un secreto puede quedar pendiente de aprobación
// (maker-checker) y exige step-up.
import { useState, type SyntheticEvent } from "react";
import { items, page, record, type Page } from "../api/parse";
import {
  ledgerEntry,
  notificationProvider,
  providerChannel,
  type LedgerEntry,
  type NotificationProvider,
  type ProviderChannel,
} from "../api/models";
import { ApiError, query, tenantPath } from "../api/http";
import {
  ActionStatus,
  Check,
  ConfirmButton,
  DataTable,
  Field,
  IncludeDeletedToggle,
  LifecycleActions,
  Section,
  Select,
  StateBadge,
} from "../components/ui";
import { useI18n } from "../i18n/I18nProvider";
import type { MessageKey } from "../i18n";
import { useAction } from "../hooks/useAction";
import { useList } from "../hooks/useList";
import { useSession } from "../state/session";

type Channel = "sms" | "email";
type Kind = "text" | "number" | "bool";

interface FieldSpec {
  readonly name: string;
  readonly labelKey: MessageKey;
  readonly kind: Kind;
  readonly required: boolean;
}

interface TypeSpec {
  readonly channel: Channel;
  readonly settings: readonly FieldSpec[];
  /** Claves del secreto (solo escritura). */
  readonly secret: readonly FieldSpec[];
}

/** Espejo de la tabla cerrada de tipos del servidor (`provider-config.ts`); el servidor valida igual. */
export const PROVIDER_TYPES: Readonly<Record<string, TypeSpec>> = {
  twilio: {
    channel: "sms",
    settings: [
      { name: "accountSid", labelKey: "providers.f.accountSid", kind: "text", required: true },
      { name: "from", labelKey: "providers.f.from", kind: "text", required: true },
    ],
    secret: [
      { name: "authToken", labelKey: "providers.f.authToken", kind: "text", required: true },
    ],
  },
  infobip: {
    channel: "sms",
    settings: [
      { name: "baseUrl", labelKey: "providers.f.baseUrl", kind: "text", required: true },
      { name: "from", labelKey: "providers.f.from", kind: "text", required: false },
    ],
    secret: [{ name: "apiKey", labelKey: "providers.f.apiKey", kind: "text", required: true }],
  },
  "aws-sns": {
    channel: "sms",
    settings: [
      { name: "region", labelKey: "providers.f.region", kind: "text", required: true },
      { name: "senderId", labelKey: "providers.f.senderId", kind: "text", required: false },
    ],
    secret: [],
  },
  smtp: {
    channel: "email",
    settings: [
      { name: "host", labelKey: "providers.f.host", kind: "text", required: true },
      { name: "port", labelKey: "providers.f.port", kind: "number", required: false },
      { name: "secure", labelKey: "providers.f.secure", kind: "bool", required: false },
      { name: "user", labelKey: "providers.f.user", kind: "text", required: false },
      { name: "from", labelKey: "providers.f.fromEmail", kind: "text", required: true },
    ],
    secret: [{ name: "password", labelKey: "providers.f.password", kind: "text", required: false }],
  },
  ses: {
    channel: "email",
    settings: [
      { name: "region", labelKey: "providers.f.region", kind: "text", required: true },
      { name: "from", labelKey: "providers.f.fromEmail", kind: "text", required: true },
    ],
    secret: [],
  },
  sendgrid: {
    channel: "email",
    settings: [{ name: "from", labelKey: "providers.f.fromEmail", kind: "text", required: true }],
    secret: [{ name: "apiKey", labelKey: "providers.f.apiKey", kind: "text", required: true }],
  },
};

const typesOf = (channel: Channel): string[] =>
  Object.entries(PROVIDER_TYPES)
    .filter(([, spec]) => spec.channel === channel)
    .map(([type]) => type);

/** Arma `settings` y `secret` desde el formulario; solo lo que se completó. */
function readSpecs(
  data: FormData,
  type: string,
): { settings: Record<string, string | number | boolean>; secret: Record<string, string> } {
  const spec = PROVIDER_TYPES[type];
  const settings: Record<string, string | number | boolean> = {};
  const secret: Record<string, string> = {};
  for (const f of spec?.settings ?? []) {
    const raw = data.get(`s-${f.name}`);
    if (f.kind === "bool") {
      if (raw === "on") settings[f.name] = true;
    } else if (typeof raw === "string" && raw.trim() !== "") {
      settings[f.name] = f.kind === "number" ? Number(raw) : raw.trim();
    }
  }
  for (const f of spec?.secret ?? []) {
    const raw = data.get(`k-${f.name}`);
    if (typeof raw === "string" && raw !== "") secret[f.name] = raw;
  }
  return { settings, secret };
}

function SpecFields(props: {
  readonly type: string;
  readonly current?: NotificationProvider | undefined;
}) {
  const { t } = useI18n();
  const spec = PROVIDER_TYPES[props.type];
  if (spec === undefined) return null;
  return (
    <>
      {spec.settings.map((f) =>
        f.kind === "bool" ? (
          <Check
            key={f.name}
            label={t(f.labelKey)}
            name={`s-${f.name}`}
            defaultChecked={props.current?.settings[f.name] === true}
          />
        ) : (
          <Field
            key={f.name}
            label={t(f.labelKey)}
            name={`s-${f.name}`}
            type={f.kind === "number" ? "number" : "text"}
            required={f.required}
            defaultValue={
              typeof props.current?.settings[f.name] === "string" ||
              typeof props.current?.settings[f.name] === "number"
                ? String(props.current.settings[f.name])
                : ""
            }
          />
        ),
      )}
      {spec.secret.map((f) => (
        <Field
          key={f.name}
          label={t("providers.secretWriteOnly", { label: t(f.labelKey) })}
          name={`k-${f.name}`}
          type="password"
          autoComplete="new-password"
          hint={
            props.current?.secretConfigured === true
              ? t("providers.secretKept")
              : t("providers.secretNew")
          }
        />
      ))}
    </>
  );
}

export function ProvidersPage() {
  const { api, can, tenantId } = useSession();
  const { t, when } = useI18n();
  const [channels, setChannels] = useState<readonly ProviderChannel[] | undefined>(undefined);
  const [withDeleted, setWithDeleted] = useState(false);
  const [editing, setEditing] = useState<NotificationProvider | undefined>(undefined);
  const [testing, setTesting] = useState<NotificationProvider | undefined>(undefined);
  const [newChannel, setNewChannel] = useState<Channel>("email");
  const [newType, setNewType] = useState("smtp");
  const create = useAction();
  const edit = useAction();
  const test = useAction();
  const manage = useAction();

  const providers = useList(
    (cursor): Promise<Page<NotificationProvider>> =>
      api.get(
        `/v1/admin/notification-providers${query({ cursor, includeDeleted: withDeleted })}`,
        (v) => {
          const r = record(v);
          // La misma respuesta trae la cadena efectiva por canal: una sola llamada.
          if (cursor === undefined) setChannels(items(providerChannel)({ items: r?.channels }));
          return page(notificationProvider)({
            items: r?.items ?? [],
            nextCursor: r?.nextCursor ?? null,
          });
        },
      ),
    `providers:${String(withDeleted)}`,
  );
  const ledger = useList(
    (): Promise<Page<LedgerEntry>> =>
      api.get(tenantPath(tenantId, "/notifications"), page(ledgerEntry)),
    `ledger:${tenantId}`,
  );

  async function submitCreate(event: SyntheticEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const name = data.get("name");
    const priority = data.get("priority");
    if (typeof name !== "string") return;
    const { settings, secret } = readSpecs(data, newType);
    const ok = await create.run(async () => {
      const res = await api.post("/v1/admin/notification-providers", {
        channel: newChannel,
        type: newType,
        name: name.trim(),
        ...(typeof priority === "string" && priority !== "" ? { priority: Number(priority) } : {}),
        settings,
        ...(Object.keys(secret).length > 0 ? { secret } : {}),
      });
      return res.status === 202 ? t("providers.pending") : undefined;
    }, t("providers.created"));
    if (ok) {
      form.reset();
      providers.reload();
    }
  }

  async function submitEdit(
    event: SyntheticEvent<HTMLFormElement>,
    current: NotificationProvider,
  ): Promise<void> {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const name = data.get("name");
    const priority = data.get("priority");
    const { settings, secret } = readSpecs(data, current.type);
    const ok = await edit.run(async () => {
      const res = await api.patch(
        `/v1/admin/notification-providers/${encodeURIComponent(current.id)}`,
        {
          ...(typeof name === "string" && name.trim() !== current.name
            ? { name: name.trim() }
            : {}),
          ...(typeof priority === "string" && priority !== ""
            ? { priority: Number(priority) }
            : {}),
          settings,
          ...(Object.keys(secret).length > 0 ? { secret } : {}),
        },
      );
      return res.status === 202 ? t("providers.pending") : undefined;
    }, t("providers.updated"));
    if (ok) {
      setEditing(undefined);
      providers.reload();
    }
  }

  async function submitTest(
    event: SyntheticEvent<HTMLFormElement>,
    current: NotificationProvider,
  ): Promise<void> {
    event.preventDefault();
    const to = new FormData(event.currentTarget).get("to");
    if (typeof to !== "string") return;
    await test.run(async () => {
      const res = await api.post(
        `/v1/admin/notification-providers/${encodeURIComponent(current.id)}/test`,
        { to: to.trim() },
      );
      const r = record(res.body);
      if (typeof r?.delivered !== "boolean") throw new ApiError(502);
      const code = typeof r.errorCode === "string" ? ` (${r.errorCode})` : "";
      return r.delivered ? t("providers.testDelivered") : t("providers.testFailed", { code });
    });
  }

  return (
    <>
      <Section title={t("providers.configured")}>
        {channels?.map((c) => (
          <div key={c.channel}>
            <h3>{t("providers.channelTitle", { channel: c.channel })}</h3>
            {c.providers.length === 0 ? (
              <p className="gd-hint">{t("providers.noneConfigured")}</p>
            ) : (
              <ol aria-label={t("providers.chain", { channel: c.channel })}>
                {c.providers.map((p) => (
                  <li key={p.name}>{t("providers.circuit", { name: p.name, state: p.state })}</li>
                ))}
              </ol>
            )}
          </div>
        ))}
      </Section>
      <Section title={t("providers.title")}>
        <ActionStatus action={manage} />
        <IncludeDeletedToggle checked={withDeleted} onChange={setWithDeleted} />
        <DataTable
          caption={t("providers.dbCaption")}
          list={providers}
          rowKey={(p) => p.id}
          empty={t("providers.dbEmpty")}
          columns={[
            { header: t("integ.name"), cell: (p) => p.name },
            { header: t("integ.channel"), cell: (p) => p.channel },
            { header: t("integ.type"), cell: (p) => p.type },
            { header: t("integ.priority"), cell: (p) => p.priority },
            {
              header: t("integ.status"),
              cell: (p) => <StateBadge status={p.status} deletedAt={p.deletedAt} />,
            },
            {
              header: t("providers.secret"),
              cell: (p) =>
                p.secretConfigured ? t("providers.secretSet") : t("providers.secretUnset"),
            },
            {
              header: t("integ.actions"),
              cell: (p) => (
                <span className="gd-row-actions">
                  <LifecycleActions
                    name={t("providers.resource", { name: p.name })}
                    status={p.status}
                    deletedAt={p.deletedAt}
                    inactive="disabled"
                    canUpdate={can("notification-providers:update")}
                    busy={manage.busy}
                    onStatus={(status) => {
                      void manage
                        .run(
                          async () => {
                            await api.patch(
                              `/v1/admin/notification-providers/${encodeURIComponent(p.id)}/status`,
                              { status },
                            );
                          },
                          status === "active"
                            ? t("providers.activated")
                            : t("providers.deactivated"),
                        )
                        .then(providers.reload);
                    }}
                  />
                  {p.deletedAt === null && can("notification-providers:update") && (
                    <button
                      type="button"
                      className="gd-button gd-button--secondary"
                      onClick={() => {
                        setEditing(p);
                        edit.reset();
                      }}
                    >
                      {t("providers.editLabel", { name: p.name })}
                    </button>
                  )}
                  {p.deletedAt === null && can("notification-providers:test") && (
                    <button
                      type="button"
                      className="gd-button gd-button--secondary"
                      onClick={() => {
                        setTesting(p);
                        test.reset();
                      }}
                    >
                      {t("providers.testLabel", { name: p.name })}
                    </button>
                  )}
                  {p.deletedAt === null && can("notification-providers:delete") && (
                    <ConfirmButton
                      label={t("providers.deleteLabel", { name: p.name })}
                      onConfirm={() => {
                        void manage
                          .run(async () => {
                            await api.delete(
                              `/v1/admin/notification-providers/${encodeURIComponent(p.id)}`,
                            );
                          }, t("providers.deleted"))
                          .then(providers.reload);
                      }}
                    />
                  )}
                </span>
              ),
            },
          ]}
        />
      </Section>
      {testing !== undefined && (
        <Section title={t("providers.testTitle", { name: testing.name })}>
          <form
            key={testing.id}
            onSubmit={(e) => {
              void submitTest(e, testing);
            }}
            noValidate
          >
            <Field
              label={testing.channel === "sms" ? t("providers.toSms") : t("providers.toEmail")}
              name="to"
              maxLength={254}
              required
              hint={t("providers.testHint")}
            />
            <ActionStatus action={test} />
            <button className="gd-button" type="submit" disabled={test.busy}>
              {t("providers.sendTest")}
            </button>
          </form>
        </Section>
      )}
      {editing !== undefined && (
        <Section title={t("providers.editLabel", { name: editing.name })}>
          <form
            key={editing.id}
            onSubmit={(e) => {
              void submitEdit(e, editing);
            }}
            noValidate
          >
            <Field
              label={t("integ.name")}
              name="name"
              defaultValue={editing.name}
              maxLength={64}
              pattern="[a-z0-9][a-z0-9._-]*"
            />
            <Field
              label={t("integ.priority")}
              name="priority"
              type="number"
              min={0}
              max={10000}
              defaultValue={String(editing.priority)}
            />
            <SpecFields type={editing.type} current={editing} />
            <ActionStatus action={edit} />
            <button className="gd-button" type="submit" disabled={edit.busy}>
              {t("providers.save")}
            </button>
          </form>
        </Section>
      )}
      {can("notification-providers:create") && (
        <Section title={t("providers.new")}>
          <form
            key={`${newChannel}:${newType}`}
            onSubmit={(e) => {
              void submitCreate(e);
            }}
            noValidate
          >
            <Select
              label={t("integ.channel")}
              name="channel"
              value={newChannel}
              onChange={(e) => {
                const channel = e.target.value === "sms" ? "sms" : "email";
                setNewChannel(channel);
                setNewType(typesOf(channel)[0] ?? "");
              }}
              options={[
                { value: "email", label: t("providers.email") },
                { value: "sms", label: t("providers.sms") },
              ]}
            />
            <Select
              label={t("integ.type")}
              name="type"
              value={newType}
              onChange={(e) => {
                setNewType(e.target.value);
              }}
              options={typesOf(newChannel).map((k) => ({ value: k, label: k }))}
            />
            <Field
              label={t("providers.nameField")}
              name="name"
              maxLength={64}
              pattern="[a-z0-9][a-z0-9._-]*"
              required
            />
            <Field label={t("integ.priority")} name="priority" type="number" min={0} max={10000} />
            <SpecFields type={newType} />
            <ActionStatus action={create} />
            <button className="gd-button" type="submit" disabled={create.busy}>
              {t("providers.createButton")}
            </button>
          </form>
        </Section>
      )}
      {can("notifications:read") && (
        <Section title={t("providers.recent")}>
          <DataTable
            caption={t("providers.ledger")}
            list={ledger}
            rowKey={(e) => e.id}
            columns={[
              { header: t("providers.date"), cell: (e) => when(e.at) },
              { header: t("integ.channel"), cell: (e) => e.channel },
              { header: t("providers.provider"), cell: (e) => e.provider },
              { header: t("providers.recipient"), cell: (e) => e.recipient },
              { header: t("providers.template"), cell: (e) => e.template },
              { header: t("integ.status"), cell: (e) => e.status },
            ]}
          />
        </Section>
      )}
    </>
  );
}
